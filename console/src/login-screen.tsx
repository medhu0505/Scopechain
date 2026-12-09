import { useState, type FormEvent, type KeyboardEvent } from 'react'
import { ArrowUpRight, Fingerprint, LockKeyhole } from 'lucide-react'
import useSWR, { mutate } from 'swr'
import { api, fetcher, type SessionResponse } from './api'

export function LoginGate({ children }: { children: React.ReactNode }) {
  const { data: session, error, isLoading } = useSWR<SessionResponse>('/api/auth/session', fetcher)
  const [password, setPassword] = useState('')
  const [submitting, setSubmitting] = useState(false)
  const [message, setMessage] = useState('')

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setMessage('')
    setSubmitting(true)
    try {
      await api<SessionResponse>('/api/auth/login', {
        method: 'POST',
        body: JSON.stringify({ password }),
      })
      setPassword('')
      await mutate('/api/auth/session')
    } catch (cause) {
      setMessage(cause instanceof Error ? cause.message : 'Unable to sign in')
    } finally {
      setSubmitting(false)
    }
  }

  function guardComposition(event: KeyboardEvent<HTMLInputElement>) {
    if (event.key === 'Enter' && (event.nativeEvent.isComposing || event.keyCode === 229)) {
      event.preventDefault()
    }
  }

  if (isLoading) return <div className="boot-screen"><span className="pulse-dot" /> Establishing secure console session</div>
  if (error) return <div className="boot-screen">Console service is unavailable. Refresh to reconnect.</div>
  if (session?.authenticated) return <>{children}</>

  return (
    <main className="login-layout">
      <section className="login-card" aria-labelledby="login-title">
        <div className="brand-lockup">
          <div className="brand-mark"><Fingerprint size={22} strokeWidth={1.8} /></div>
          <span>scopechain</span>
        </div>
        <div className="login-copy">
          <span className="eyebrow">CONTROL PLANE / AUTHENTICATION</span>
          <h1 id="login-title">Secure access<br />to your console.</h1>
          <p>Sign in with your console administrator password to review live policy decisions and approval requests.</p>
        </div>
        {session?.demoPasswordActive && (
          <div className="demo-banner" role="note">
            <span className="status-indicator" />
            <span><strong>Local demo session</strong><br />Starter password: <code>demo-admin</code></span>
          </div>
        )}
        <form className="login-form" onSubmit={submit}>
          <label htmlFor="console-password">Administrator password</label>
          <div className="password-field">
            <LockKeyhole size={16} aria-hidden="true" />
            <input id="console-password" type="password" autoComplete="current-password" value={password} onChange={(event) => setPassword(event.target.value)} onKeyDown={guardComposition} placeholder="Enter password" required />
          </div>
          {message && <p className="form-error" role="alert">{message}</p>}
          <button className="button button-primary login-submit" type="submit" disabled={submitting || !password}>
            {submitting ? 'Verifying…' : 'Sign in'} <ArrowUpRight size={16} />
          </button>
        </form>
        <div className="login-foot"><span className="pulse-dot" /> Local session · HttpOnly cookie</div>
      </section>
      <aside className="login-aside" aria-label="Security control plane details">
        <div className="aside-grid" />
        <div className="aside-content">
          <span className="eyebrow">POLICY GATEWAY / 01</span>
          <div className="signal-ring"><span /></div>
          <h2>Every tool call.<br />Accounted for.</h2>
          <p>Deterministic policy enforcement, payload-bound human approval, and a cryptographically verifiable audit trail.</p>
          <div className="aside-meta"><span>POLICY ENGINE</span><strong>ACTIVE</strong><span>·</span><span>LEDGER</span><strong>VERIFIED</strong></div>
        </div>
        <div className="aside-footer">SCOPECHAIN CONSOLE <span>LOCAL CONTROL PLANE</span></div>
      </aside>
    </main>
  )
}
