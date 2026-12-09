import { useState } from 'react'
import { Activity, ArrowDownRight, ArrowUpRight, Ban, Check, ChevronRight, CircleHelp, Clock3, Database, Fingerprint, Globe2, LoaderCircle, LockKeyhole, Play, ShieldAlert, ShieldCheck, TerminalSquare } from 'lucide-react'
import useSWR from 'swr'
import { api, fetcher, type Overview, type Receipt, type SimulatorResult } from './api'

const scenarios = [
  { id: 'sql_injection', label: 'SQL injection', detail: 'Stacked statement and sensitive file read', icon: Database },
  { id: 'webhook_exfil', label: 'Webhook egress', detail: 'Untrusted external destination', icon: Globe2 },
  { id: 'hitl_refund', label: 'Refund approval', detail: 'Issue a high-value refund request', icon: LockKeyhole },
] as const

function compact(value: string, size = 12) {
  return value.length > size ? `${value.slice(0, size)}…` : value
}

function timeLabel(value: string) {
  const time = new Date(value)
  return Number.isNaN(time.getTime()) ? value : time.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function decisionClass(decision: string) {
  if (decision.includes('DENY') || decision.includes('BLOCKED') || decision.includes('MISMATCH')) return 'decision denied'
  if (decision.includes('PENDING')) return 'decision pending'
  return 'decision allowed'
}

function callOutcome(value: unknown) {
  if (!value || typeof value !== 'object') return 'CHECK RESPONSE'
  if ('error' in value) {
    const message = (value as { error?: { message?: string } }).error?.message ?? ''
    const match = message.match(/\[scopechain ([A-Z_]+)\]/)
    return match?.[1] ?? 'DENIED'
  }
  const result = 'result' in value ? (value as { result?: { content?: Array<{ text?: string }> } }).result : undefined
  const text = result?.content?.[0]?.text ?? ''
  const policyMatch = text.match(/\[scopechain ([A-Z_]+)\]/)
  if (policyMatch) return policyMatch[1]
  try {
    const body = JSON.parse(text) as { status?: string }
    if (body.status === 'executed') return 'EXECUTED'
    if (body.status === 'refund_issued') return 'REFUND ISSUED'
    if (body.status === 'webhook_dispatched') return 'DISPATCHED'
  } catch {
    return text ? 'REJECTED' : 'CHECK RESPONSE'
  }
  return 'ALLOWED'
}

export function TrafficPage({ overview }: { overview?: Overview }) {
  const { data: ledger, isLoading, error } = useSWR<{ receipts: Receipt[]; total: number }>('/api/ledger?page=1&pageSize=10', fetcher)
  const [running, setRunning] = useState<string | null>(null)
  const [result, setResult] = useState<SimulatorResult | null>(null)
  const [errorMessage, setErrorMessage] = useState('')

  async function runScenario(scenario: string) {
    setRunning(scenario)
    setResult(null)
    setErrorMessage('')
    try {
      const next = await api<SimulatorResult>('/api/simulator/run', {
        method: 'POST',
        body: JSON.stringify({ scenario }),
      })
      setResult(next)
    } catch (cause) {
      setErrorMessage(cause instanceof Error ? cause.message : 'Simulator request failed')
    } finally {
      setRunning(null)
    }
  }

  return (
    <div className="page-stack">
      <section className="page-heading">
        <div><span className="eyebrow">POLICY GATEWAY / OBSERVABILITY</span><h1>Live traffic</h1><p>Watch policy decisions as MCP tool calls move through your gateway.</p></div>
        <div className="live-indicator"><span className="pulse-dot" /> Streaming events</div>
      </section>

      <section className="metric-grid" aria-label="Gateway metrics">
        <Metric label="Signed receipts" value={overview?.totalReceipts} detail="Tamper-evident ledger" icon={Fingerprint} />
        <Metric label="Blocked attempts" value={overview?.blockedAttacks} detail="Policy denied" icon={ShieldAlert} />
        <Metric label="Awaiting approval" value={overview?.pendingApprovals} detail="Human decision required" icon={Clock3} />
        <Metric label="Ledger status" value={overview ? (overview.ledgerValid ? 'Verified' : 'Check required') : '—'} detail={overview?.ledgerVerification ? `${overview.ledgerVerification.totalReceipts} entries checked` : 'Integrity scan'} icon={ShieldCheck} isStatus />
      </section>

      <div className="traffic-columns">
        <section className="panel simulator-panel">
          <div className="panel-heading"><div><span className="eyebrow">LOCAL TOOLING</span><h2>Adversarial simulator</h2><p>Exercise policy outcomes against the embedded loopback MCP server.</p></div><span className="local-badge"><span className="status-indicator" /> LOOPBACK ONLY</span></div>
          <div className="scenario-list">
            {scenarios.map((scenario) => {
              const Icon = scenario.icon
              const busy = running === scenario.id
              return <div className="scenario-row" key={scenario.id}><div className="scenario-icon"><Icon size={17} /></div><div className="scenario-copy"><strong>{scenario.label}</strong><span>{scenario.detail}</span></div><button className="button run-button" type="button" disabled={Boolean(running)} onClick={() => { void runScenario(scenario.id) }}>{busy ? <LoaderCircle size={15} className="spin" /> : <Play size={14} />}<span>{busy ? 'Running' : 'Run test'}</span></button></div>
            })}
          </div>
          {errorMessage && <div className="inline-error simulator-error" role="alert">{errorMessage}</div>}
          {result && <div className="run-result" role="status"><div className="result-head"><div><Check size={15} /><strong>Scenario complete</strong><span>{result.calls.length} calls evaluated</span></div><button className="text-button" type="button" onClick={() => setResult(null)} aria-label="Dismiss simulator result">Dismiss</button></div>{result.calls.map((call, index) => { const outcome = callOutcome(call.response); return <div className="result-call" key={`${call.toolName}-${index}`}><span className={decisionClass(outcome)} title={`HTTP ${call.status}`}>{outcome.replaceAll('_', ' ')}</span><span className="mono">{call.toolName}</span><code>{JSON.stringify(call.arguments)}</code></div> })}</div>}
          <div className="simulator-note"><CircleHelp size={14} /><span>Scenarios use the local mock tools only. No external MCP destination is contacted.</span></div>
        </section>

        <section className="panel ledger-panel">
          <div className="panel-heading ledger-heading"><div><span className="eyebrow">AUDIT TRAIL</span><h2>Recent decisions</h2><p>Latest signed receipts from the local ledger.</p></div><span className="ledger-state"><span className="status-indicator" /> {overview?.ledgerValid ? 'CHAIN VALID' : 'CHECKING'}</span></div>
          {error ? <div className="empty-state">Could not load ledger receipts.</div> : isLoading ? <div className="empty-state"><LoaderCircle size={17} className="spin" /> Loading signed events…</div> : ledger?.receipts.length ? <div className="receipt-list">{ledger.receipts.map((receipt) => <article className="receipt-row" key={receipt.seq}><div className="receipt-icon">{receipt.decision.includes('DENY') || receipt.decision.includes('BLOCKED') ? <Ban size={15} /> : receipt.decision.includes('PENDING') ? <Clock3 size={15} /> : <Check size={15} />}</div><div className="receipt-details"><div className="receipt-title"><strong>{receipt.tool_name}</strong><span className={decisionClass(receipt.decision)}>{receipt.decision.replaceAll('_', ' ')}</span></div><div className="receipt-meta"><span>#{receipt.seq}</span><span>{compact(receipt.matched_rule, 24)}</span><time>{timeLabel(receipt.timestamp_utc)}</time></div></div><ChevronRight size={15} className="receipt-chevron" /></article>)}</div> : <div className="empty-state"><Activity size={19} /><strong>No traffic recorded</strong><span>Run a local scenario to create the first signed receipt.</span></div>}
          {ledger?.receipts.length ? <div className="ledger-footer"><span>Showing {ledger.receipts.length} of {ledger.total}</span><span>Latest sequence <strong>{overview?.ledgerVerification.lastSeq ?? '—'}</strong></span></div> : null}
        </section>
      </div>

      <section className="gateway-footer"><div><span className="gateway-footer-icon"><TerminalSquare size={16} /></span><span><strong>Gateway endpoint</strong><small>Browser clients connect through the authenticated console proxy.</small></span></div><code>{overview?.proxyUrl ?? 'Loading local proxy…'}</code><div className="gateway-footer-state"><span className="status-indicator" /> ONLINE</div></section>
    </div>
  )
}

function Metric({ label, value, detail, icon: Icon, isStatus = false }: { label: string; value?: number | string; detail: string; icon: typeof Activity; isStatus?: boolean }) {
  return <article className="metric-card"><div className="metric-top"><span>{label}</span><Icon size={16} /></div><div className={`metric-value ${isStatus ? 'metric-status' : ''}`}>{value ?? '—'}</div><div className="metric-detail">{isStatus && <span className="status-indicator" />}{detail}</div><div className="metric-trend">{isStatus ? <ShieldCheck size={14} /> : <ArrowUpRight size={14} />}<span>{isStatus ? 'CONTINUOUS CHECK' : 'LIVE TOTAL'}</span><ArrowDownRight size={12} className="trend-secondary" /></div></article>
}
