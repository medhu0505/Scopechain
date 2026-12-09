import crypto from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'

const COOKIE_NAME = 'scopechain_console_session'
const SESSION_TTL_SECONDS = 8 * 60 * 60

export interface ConsoleAuth {
  demoMode: boolean
  password: string
  secureCookie: boolean
}

function safeEqual(a: string, b: string): boolean {
  const left = Buffer.from(a)
  const right = Buffer.from(b)
  return left.length === right.length && crypto.timingSafeEqual(left, right)
}

function sign(value: string, secret: string): string {
  return crypto.createHmac('sha256', secret).update(value).digest('base64url')
}

function sessionSecret(auth: ConsoleAuth): string {
  return crypto.createHash('sha256').update(`scopechain-console:${auth.password}`).digest('hex')
}

function parseCookies(req: IncomingMessage): Map<string, string> {
  const cookies = new Map<string, string>()
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const separator = part.indexOf('=')
    if (separator < 1) continue
    const name = part.slice(0, separator).trim()
    const value = part.slice(separator + 1).trim()
    try {
      cookies.set(name, decodeURIComponent(value))
    } catch {
      continue
    }
  }
  return cookies
}

export function createConsoleAuth(env: NodeJS.ProcessEnv = process.env): ConsoleAuth {
  const demoMode = env.SCOPECHAIN_DEMO_MODE === 'true'
  const password = env.SCOPECHAIN_CONSOLE_PASSWORD?.trim() || (demoMode ? 'demo-admin' : '')
  if (!password) throw new Error('Set SCOPECHAIN_CONSOLE_PASSWORD. The demo-admin fallback is available only when SCOPECHAIN_DEMO_MODE=true.')
  return { demoMode, password, secureCookie: env.NODE_ENV === 'production' }
}

export function isValidPassword(auth: ConsoleAuth, candidate: unknown): boolean {
  return typeof candidate === 'string' && safeEqual(auth.password, candidate)
}

export function setSessionCookie(res: ServerResponse, auth: ConsoleAuth): void {
  const expires = Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS
  const payload = `${expires}.${crypto.randomBytes(18).toString('base64url')}`
  const value = `${payload}.${sign(payload, sessionSecret(auth))}`
  const secure = auth.secureCookie ? '; Secure' : ''
  res.setHeader('set-cookie', `${COOKIE_NAME}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_TTL_SECONDS}${secure}`)
}

export function clearSessionCookie(res: ServerResponse, auth: ConsoleAuth): void {
  const secure = auth.secureCookie ? '; Secure' : ''
  res.setHeader('set-cookie', `${COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`)
}

export function hasValidSession(req: IncomingMessage, auth: ConsoleAuth): boolean {
  const token = parseCookies(req).get(COOKIE_NAME)
  if (!token) return false
  const [expiresRaw, nonce, signature, extra] = token.split('.')
  if (!expiresRaw || !nonce || !signature || extra !== undefined) return false
  const expires = Number(expiresRaw)
  if (!Number.isSafeInteger(expires) || expires <= Math.floor(Date.now() / 1000)) return false
  const payload = `${expiresRaw}.${nonce}`
  return safeEqual(signature, sign(payload, sessionSecret(auth)))
}

export function requestHasValidOrigin(req: IncomingMessage): boolean {
  const originHeader = req.headers.origin
  const host = req.headers.host
  if (typeof originHeader !== 'string' || typeof host !== 'string') return false
  try {
    const origin = new URL(originHeader)
    const forwardedProto = req.headers['x-forwarded-proto']
    const socket = req.socket as typeof req.socket & { encrypted?: boolean }
    const expectedProtocol = typeof forwardedProto === 'string'
      ? forwardedProto.split(',')[0]?.trim()
      : socket.encrypted ? 'https' : 'http'
    return origin.host.toLowerCase() === host.toLowerCase() && origin.protocol === `${expectedProtocol}:`
  } catch {
    return false
  }
}

export function isJsonRequest(req: IncomingMessage): boolean {
  const header = req.headers['content-type']
  return typeof header === 'string' && header.split(';')[0]?.trim().toLowerCase() === 'application/json'
}

export function requireSession(req: IncomingMessage, res: ServerResponse, auth: ConsoleAuth): boolean {
  if (hasValidSession(req, auth)) return true
  res.writeHead(401, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' })
  res.end(JSON.stringify({ error: 'Authentication required' }))
  return false
}
