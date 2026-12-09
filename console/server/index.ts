import crypto from 'node:crypto'
import fs from 'node:fs'
import http from 'node:http'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { JSON_SCHEMA, dump as dumpYaml, load as loadYaml } from 'js-yaml'
import {
  HitlBroker,
  HitlStore,
  MCP_PROTOCOL_VERSION,
  PolicyEngine,
  PolicyInterceptor,
  PolicyConfigSchema,
  ReceiptLedger,
  StreamableHttpMcpProxy,
  TerminalHitlNotifier,
  canonicalizeToolPayload,
  extractOrGenerateTraceparent,
  loadOrGenerateBrokerToken,
  loadOrGenerateEd25519KeyPair,
  loadPolicyFile,
  openScopechainDatabase,
  verifyLedger,
} from '../../src/index.js'
import { startMockMcpHttpServer } from '../../examples/demo/mock-mcp-server.js'
import { clearSessionCookie, createConsoleAuth, hasValidSession, isJsonRequest, isValidPassword, requestHasValidOrigin, requireSession, setSessionCookie } from './auth.js'
import { EventHub } from './events.js'
import { LocalSimulator, type SimulatorScenario } from './simulator.js'

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..')
const CONSOLE_DIR = path.resolve(ROOT, 'console')
const DATA_DIR = path.resolve(CONSOLE_DIR, '.data')
const DEMO_MODE = process.env.SCOPECHAIN_DEMO_MODE === 'true'
const auth = createConsoleAuth()
const eventHub = new EventHub()
const bodyLimit = 1024 * 1024
const safeMethods = new Set(['GET', 'HEAD', 'OPTIONS'])

fs.mkdirSync(DATA_DIR, { recursive: true, mode: 0o700 })
const configuredPolicyPath = path.resolve(process.env.SCOPECHAIN_POLICY_PATH || path.join(ROOT, 'policy.yaml'))
const policyPath = DEMO_MODE ? path.join(DATA_DIR, 'policy.yaml') : configuredPolicyPath
if (DEMO_MODE && !fs.existsSync(policyPath)) {
  try {
    fs.copyFileSync(configuredPolicyPath, policyPath, fs.constants.COPYFILE_EXCL)
    fs.chmodSync(policyPath, 0o600)
  } catch (error) {
    if (!fs.existsSync(policyPath)) throw error
  }
}
const initialPolicy = loadPolicyFile(policyPath)
const dbPath = DEMO_MODE
  ? path.join(DATA_DIR, 'scopechain-demo.sqlite')
  : path.resolve(process.env.SCOPECHAIN_DB_PATH || initialPolicy.storage.sqlite_path)
if (DEMO_MODE && !dbPath.startsWith(`${DATA_DIR}${path.sep}`)) throw new Error('Demo database must stay inside console/.data')
const keysDir = DEMO_MODE
  ? path.join(DATA_DIR, 'keys')
  : path.resolve(process.env.SCOPECHAIN_KEYS_DIR || initialPolicy.ledger.keys_dir)
const db = openScopechainDatabase(dbPath)
const keyPair = loadOrGenerateEd25519KeyPair(keysDir)
const brokerToken = loadOrGenerateBrokerToken(keysDir)
const store = new HitlStore(db)
const broker = new HitlBroker({
  store,
  config: { ...initialPolicy.hitl, broker_host: '127.0.0.1', broker_port: 0, http_wait_timeout_ms: Math.min(initialPolicy.hitl.http_wait_timeout_ms, 1200) },
  notifiers: DEMO_MODE ? [new TerminalHitlNotifier()] : [],
  authToken: brokerToken.token,
})
const policyEngine = new PolicyEngine(initialPolicy)
const ledger = new ReceiptLedger(db, keyPair)
const interceptor = new PolicyInterceptor({ policyEngine, hitlBroker: broker, ledger })
let mockServer: Awaited<ReturnType<typeof startMockMcpHttpServer>> | undefined
let targetUrl = process.env.SCOPECHAIN_UPSTREAM_URL || ''
if (DEMO_MODE) {
  mockServer = await startMockMcpHttpServer(0, '127.0.0.1')
  targetUrl = mockServer.url
}
if (!targetUrl) throw new Error('Set SCOPECHAIN_UPSTREAM_URL or enable SCOPECHAIN_DEMO_MODE=true')
const proxyPort = Number(process.env.SCOPECHAIN_PROXY_PORT || 4000)
const proxyHost = process.env.SCOPECHAIN_PROXY_HOST || '127.0.0.1'
const proxy = new StreamableHttpMcpProxy({ targetUrl, host: proxyHost, port: proxyPort, interceptor, hitlBroker: broker })
await proxy.start()
const simulator = DEMO_MODE ? new LocalSimulator(proxy.getProxyUrl()) : undefined

const appendReceipt = ledger.append.bind(ledger)
ledger.append = (input) => {
  const receipt = appendReceipt(input)
  eventHub.publish('receipt', receipt)
  return receipt
}
const approvalExpiryTimers = new Map<string, NodeJS.Timeout>()

function scheduleApprovalExpiry(record: import('../../src/types.js').ApprovalRecord): void {
  const delay = Math.max(1, record.expires_at - Date.now() + 1)
  const timer = setTimeout(() => {
    approvalExpiryTimers.delete(record.approval_id)
    const current = store.getApproval(record.approval_id)
    if (!current || current.status !== 'PENDING') return
    if (current.expires_at > Date.now()) {
      publishApproval(current)
      return
    }
    eventHub.publish('approval', { ...current, status: 'EXPIRED' })
  }, Math.min(delay, 2_147_483_647))
  timer.unref()
  approvalExpiryTimers.set(record.approval_id, timer)
}

function publishApproval(record: import('../../src/types.js').ApprovalRecord): void {
  const previous = approvalExpiryTimers.get(record.approval_id)
  if (previous) clearTimeout(previous)
  approvalExpiryTimers.delete(record.approval_id)
  eventHub.publish('approval', record)
  if (record.status === 'PENDING' && record.expires_at > Date.now()) scheduleApprovalExpiry(record)
}

const createPendingApproval = store.createPendingApproval.bind(store)
store.createPendingApproval = (params) => {
  const record = createPendingApproval(params)
  publishApproval(record)
  return record
}
const decideApproval = store.decideApproval.bind(store)
store.decideApproval = (approvalId, input, nowMs) => {
  const result = decideApproval(approvalId, input, nowMs)
  if (result.record) publishApproval(result.record)
  return result
}
const consumeApproval = store.consumeApprovalAtomically.bind(store)
store.consumeApprovalAtomically = (approvalId, payloadHash, nowMs) => {
  const result = consumeApproval(approvalId, payloadHash, nowMs)
  if (result.record) publishApproval(result.record)
  return result
}

function sendJson(res: http.ServerResponse, status: number, payload: unknown): void {
  const text = JSON.stringify(payload)
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'content-length': Buffer.byteLength(text), 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' })
  res.end(text)
}

async function readJson(req: http.IncomingMessage): Promise<unknown> {
  const chunks: Buffer[] = []
  let bytes = 0
  for await (const chunk of req) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)
    bytes += buffer.length
    if (bytes > bodyLimit) throw new Error('Request body exceeds 1 MiB')
    chunks.push(buffer)
  }
  if (!chunks.length) return {}
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

function parseIntParam(value: string | null, fallback: number, min: number, max: number): number {
  if (value === null) return fallback
  const parsed = Number(value)
  return Number.isInteger(parsed) ? Math.min(max, Math.max(min, parsed)) : fallback
}

function authorizeBrokerRequest(pathname: string, method: 'GET' | 'POST', body?: unknown): Promise<Response> {
  return fetch(`${broker.getBaseUrl()}${pathname}`, {
    method,
    headers: { authorization: `Bearer ${brokerToken.token}`, ...(body !== undefined ? { 'content-type': 'application/json' } : {}) },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
    signal: AbortSignal.timeout(3000),
  })
}

function getOverview() {
  const receipts = ledger.listReceipts()
  const verification = ledger.verify()
  const blocked = receipts.filter((row) => row.decision === 'DENY' || row.decision === 'HITL_DENIED' || row.decision === 'HITL_EXPIRED' || row.decision === 'HITL_PAYLOAD_MISMATCH' || row.decision === 'HITL_REPLAY_BLOCKED' || row.decision === 'HEADER_MISMATCH_DENY').length
  return {
    totalReceipts: receipts.length,
    blockedAttacks: blocked,
    pendingApprovals: store.listPendingApprovals().length,
    ledgerValid: verification.valid,
    ledgerVerification: verification,
    publicKeyFingerprint: keyPair.publicKeyFingerprint,
    proxyUrl: proxy.getProxyUrl(),
    protocolVersion: MCP_PROTOCOL_VERSION,
    demoMode: DEMO_MODE,
    demoPasswordActive: DEMO_MODE && !process.env.SCOPECHAIN_CONSOLE_PASSWORD,
  }
}

async function handleApi(req: http.IncomingMessage, res: http.ServerResponse, url: URL): Promise<void> {
  const method = req.method ?? 'GET'
  const pathname = url.pathname

  if (method === 'GET' && pathname === '/api/auth/session') {
    sendJson(res, 200, { authenticated: hasValidSession(req, auth), demoMode: DEMO_MODE, demoPasswordActive: DEMO_MODE && !process.env.SCOPECHAIN_CONSOLE_PASSWORD })
    return
  }

  if (!safeMethods.has(method)) {
    if (!requestHasValidOrigin(req)) return sendJson(res, 403, { error: 'Request Origin must match this Console origin' })
    if (!isJsonRequest(req)) return sendJson(res, 415, { error: 'Content-Type must be application/json' })
  }

  if (method === 'POST' && pathname === '/api/auth/login') {
    const body = await readJson(req)
    if (!isRecord(body) || !isValidPassword(auth, body.password)) return sendJson(res, 401, { error: 'Invalid administrator password' })
    setSessionCookie(res, auth)
    sendJson(res, 200, { authenticated: true, demoMode: DEMO_MODE, demoPasswordActive: DEMO_MODE && !process.env.SCOPECHAIN_CONSOLE_PASSWORD })
    return
  }

  if (method === 'POST' && pathname === '/api/auth/logout') {
    clearSessionCookie(res, auth)
    sendJson(res, 200, { authenticated: false })
    return
  }

  if (!requireSession(req, res, auth)) return

  if (method === 'GET' && pathname === '/api/overview') {
    sendJson(res, 200, getOverview())
    return
  }

  if (method === 'GET' && pathname === '/api/events') {
    res.writeHead(200, { 'content-type': 'text/event-stream; charset=utf-8', 'cache-control': 'no-cache, no-transform', connection: 'keep-alive', 'x-accel-buffering': 'no' })
    res.write(`event: ready\ndata: ${JSON.stringify({ connected: true, at: new Date().toISOString() })}\n\n`)
    eventHub.addClient(res)
    return
  }

  if (method === 'GET' && pathname === '/api/approvals') {
    const approvals = new Map<string, ReturnType<HitlStore['listRecentApprovals']>[number]>()
    for (const approval of [...store.listRecentApprovals(100), ...store.listPendingApprovals()]) {
      approvals.set(approval.approval_id, approval)
    }
    const now = Date.now()
    const rows = [...approvals.values()]
      .map((approval) => approval.status === 'PENDING' && approval.expires_at <= now
        ? { ...approval, status: 'EXPIRED' as const }
        : approval)
      .sort((left, right) => right.created_at - left.created_at)
    sendJson(res, 200, { approvals: rows })
    return
  }

  const approvalMatch = /^\/api\/approvals\/(apr_[0-9a-f]{24})\/decision$/.exec(pathname)
  if (method === 'POST' && approvalMatch) {
    const approvalId = approvalMatch[1]!
    const body = await readJson(req)
    if (!isRecord(body) || (body.decision !== 'APPROVED' && body.decision !== 'DENIED')) return sendJson(res, 400, { error: 'decision must be APPROVED or DENIED' })
    const response = await authorizeBrokerRequest(`/approvals/${approvalId}/decision`, 'POST', { decision: body.decision, ...(typeof body.decided_by === 'string' ? { decided_by: body.decided_by.slice(0, 128) } : {}) })
    const result = await response.json().catch(() => ({ error: 'Broker returned invalid JSON' }))
    sendJson(res, response.status, result)
    return
  }

  if (method === 'GET' && pathname === '/api/policy') {
    sendJson(res, 200, { policy: fs.readFileSync(policyPath, 'utf8'), config: policyEngine.getPolicy() })
    return
  }

  if (method === 'PUT' && pathname === '/api/policy') {
    const body = await readJson(req)
    if (!isRecord(body) || typeof body.policy !== 'string' || body.policy.length > 256_000) return sendJson(res, 400, { error: 'policy must be a YAML string up to 256 KiB' })
    const raw: unknown = loadYaml(body.policy, { schema: JSON_SCHEMA })
    const parsed = PolicyConfigSchema.parse(raw)
    const serialized = dumpYaml(parsed, { noRefs: true, lineWidth: 120 })
    const directory = path.dirname(policyPath)
    const temporaryPath = path.join(directory, `.policy-${crypto.randomUUID()}.tmp`)
    fs.writeFileSync(temporaryPath, serialized, { mode: 0o600, flag: 'wx' })
    fs.renameSync(temporaryPath, policyPath)
    policyEngine.replacePolicy(parsed)
    eventHub.publish('approval', { type: 'policy_reloaded', at: new Date().toISOString() })
    sendJson(res, 200, { ok: true, config: parsed })
    return
  }

  if (method === 'POST' && pathname === '/api/policy/dry-run') {
    const body = await readJson(req)
    if (!isRecord(body) || typeof body.toolName !== 'string' || !body.toolName.trim() || !isRecord(body.arguments)) return sendJson(res, 400, { error: 'toolName and object arguments are required' })
    const toolName = body.toolName.trim().slice(0, 200)
    const args = body.arguments
    const { canonical, payloadHash } = canonicalizeToolPayload(toolName, args)
    const decision = policyEngine.evaluate({ toolName, arguments: args, traceparent: extractOrGenerateTraceparent({}), transport: 'streamable-http' })
    sendJson(res, 200, { verdict: decision.verdict, matchedRule: decision.matchedRule, reason: decision.reason, evaluator: decision.evaluator ?? null, details: decision.details ?? null, canonicalPayload: canonical, payloadHash })
    return
  }

  if (method === 'GET' && pathname === '/api/ledger') {
    const page = parseIntParam(url.searchParams.get('page'), 1, 1, 1_000_000)
    const pageSize = parseIntParam(url.searchParams.get('pageSize'), 50, 1, 200)
    const decision = url.searchParams.get('decision')?.slice(0, 64)
    const toolName = url.searchParams.get('tool_name')?.slice(0, 200)
    const query = url.searchParams.get('q')?.slice(0, 256).toLowerCase()
    const filtered = ledger.listReceipts().filter((row) => (!decision || row.decision === decision) && (!toolName || row.tool_name === toolName) && (!query || [row.curr_hash, row.prev_hash, row.traceparent].some((field) => field.toLowerCase().includes(query))))
    sendJson(res, 200, { receipts: filtered.slice((page - 1) * pageSize, page * pageSize), page, pageSize, total: filtered.length })
    return
  }

  if (method === 'POST' && pathname === '/api/ledger/verify') {
    const body = await readJson(req)
    let checkpoint
    if (isRecord(body) && body.checkpoint !== undefined) {
      try { checkpoint = JSON.parse(JSON.stringify(body.checkpoint)) } catch { return sendJson(res, 400, { error: 'Invalid checkpoint JSON' }) }
    }
    const report = verifyLedger(db, keyPair.publicKey, checkpoint ? { checkpoint } : undefined)
    sendJson(res, 200, report)
    return
  }

  if (method === 'POST' && pathname === '/api/ledger/checkpoint') {
    sendJson(res, 200, ledger.createCheckpoint())
    return
  }

  if (method === 'POST' && pathname === '/api/simulator/run') {
    if (!DEMO_MODE || !simulator) return sendJson(res, 404, { error: 'Simulator is available only in demo mode' })
    const body = await readJson(req)
    if (!isRecord(body) || !['sql_injection', 'webhook_exfil', 'hitl_refund', 'payload_mutation_and_replay'].includes(String(body.scenario))) return sendJson(res, 400, { error: 'Unknown simulator scenario' })
    try {
      const result = await simulator.run(body.scenario as SimulatorScenario, typeof body.approvalId === 'string' ? body.approvalId : undefined)
      sendJson(res, 200, result)
    } catch (error) {
      sendJson(res, 400, { error: error instanceof Error ? error.message : 'Simulator request failed' })
    }
    return
  }

  if (method === 'POST' && pathname === '/api/simulator/tamper-tail') {
    if (!DEMO_MODE) return sendJson(res, 404, { error: 'Demo-only endpoint' })
    const row = db.prepare('SELECT seq FROM ledger_receipts ORDER BY seq DESC LIMIT 1').get() as { seq: number } | undefined
  if (row) {
    db.prepare('DELETE FROM ledger_receipts WHERE seq = ?').run(row.seq)
    eventHub.publish('receipt', { type: 'tail_truncated', removedSeq: row.seq })
  }
  sendJson(res, 200, { removedSeq: row?.seq ?? null, tampered: Boolean(row), checkpointRequiredForTruncationDetection: Boolean(row) })
    return
  }

  if (method === 'POST' && pathname === '/api/simulator/reset-demo') {
    if (!DEMO_MODE) return sendJson(res, 404, { error: 'Demo-only endpoint' })
    const tx = db.transaction(() => {
      db.prepare('DELETE FROM ledger_receipts').run()
      db.prepare('DELETE FROM hitl_approvals').run()
    })
  tx.immediate()
  for (const timer of approvalExpiryTimers.values()) clearTimeout(timer)
  approvalExpiryTimers.clear()
  eventHub.publish('receipt', { type: 'ledger_reset' })
  sendJson(res, 200, { ok: true, verification: ledger.verify() })
  return
  }

  sendJson(res, 404, { error: 'Not found' })
}

const server = http.createServer((req, res) => {
  void (async () => {
    const url = new URL(req.url ?? '/', `http://${req.headers.host ?? 'localhost'}`)
    if (url.pathname.startsWith('/api/')) return handleApi(req, res, url)
    if (url.pathname === '/health') return sendJson(res, 200, { status: 'ok', service: 'scopechain-console-bff', demoMode: DEMO_MODE, proxyUrl: proxy.getProxyUrl() })
    if (url.pathname === '/' && process.env.NODE_ENV === 'production') {
      const htmlPath = path.join(CONSOLE_DIR, 'dist', 'index.html')
      if (fs.existsSync(htmlPath)) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-cache' })
        res.end(fs.readFileSync(htmlPath))
        return
      }
    }
    sendJson(res, 404, { error: 'Not found' })
  })().catch((error: unknown) => {
    if (res.headersSent) return res.destroy()
    const status = error instanceof SyntaxError ? 400 : error instanceof Error && error.name === 'ZodError' ? 400 : 500
    sendJson(res, status, { error: status === 500 ? 'Console request failed' : error instanceof Error ? error.message : 'Invalid request' })
  })
})

server.listen(Number(process.env.SCOPECHAIN_CONSOLE_PORT || 3000), process.env.SCOPECHAIN_CONSOLE_HOST || '127.0.0.1', () => {
  process.stdout.write(`[scopechain console] BFF listening on ${process.env.SCOPECHAIN_CONSOLE_HOST || '127.0.0.1'}:${process.env.SCOPECHAIN_CONSOLE_PORT || 3000}\n`)
  process.stdout.write(`[scopechain console] MCP proxy listening at ${proxy.getProxyUrl()}\n`)
  if (DEMO_MODE) process.stdout.write('[scopechain console] DEMO MODE: demo-admin password is active unless SCOPECHAIN_CONSOLE_PASSWORD is configured\n')
})

async function shutdown(): Promise<void> {
  server.close()
  await proxy.stop()
  await mockServer?.close()
  db.close()
}
process.once('SIGINT', () => { void shutdown().finally(() => process.exit(0)) })
process.once('SIGTERM', () => { void shutdown().finally(() => process.exit(0)) })
