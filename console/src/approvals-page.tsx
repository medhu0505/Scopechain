import { useState } from 'react'
import { Check, CheckCheck, Clock3, Fingerprint, LoaderCircle, LockKeyhole, Play, ShieldAlert, X } from 'lucide-react'
import useSWR, { mutate } from 'swr'
import { api, fetcher, type Approval, type SimulatorResult } from './api'

function formatDate(milliseconds: number) {
  return new Date(milliseconds).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
}

function payloadSummary(serialized: string) {
  try {
    const payload = JSON.parse(serialized) as { toolName?: string; arguments?: Record<string, unknown> }
    return { toolName: payload.toolName ?? 'Unknown tool', args: payload.arguments ?? {} }
  } catch {
    return { toolName: 'Unknown tool', args: {} }
  }
}

export function ApprovalsPage() {
  const { data, error, isLoading } = useSWR<{ approvals: Approval[] }>('/api/approvals', fetcher, { refreshInterval: 15_000 })
  const [filter, setFilter] = useState<'ALL' | 'PENDING' | 'DECIDED'>('PENDING')
  const [busyId, setBusyId] = useState('')
  const [notice, setNotice] = useState('')
  const [runResult, setRunResult] = useState<SimulatorResult | null>(null)
  const rows = data?.approvals ?? []
  const pendingCount = rows.filter((row) => row.status === 'PENDING' && row.expires_at > Date.now()).length
  const visibleRows = rows.filter((row) => filter === 'ALL' || (filter === 'PENDING' ? row.status === 'PENDING' : row.status !== 'PENDING'))

  async function decide(approvalId: string, decision: 'APPROVED' | 'DENIED') {
    setBusyId(approvalId)
    setNotice('')
    try {
      await api(`/api/approvals/${approvalId}/decision`, {
        method: 'POST',
        body: JSON.stringify({ decision }),
      })
      await Promise.all([mutate('/api/approvals'), mutate('/api/overview')])
      setNotice(decision === 'APPROVED' ? 'Approval granted. This decision is bound to the exact payload hash.' : 'Request denied. No tool call was authorized.')
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : 'Decision could not be saved')
    } finally {
      setBusyId('')
    }
  }

  async function testReplay(approvalId: string) {
    setBusyId(approvalId)
    setRunResult(null)
    setNotice('')
    try {
      const next = await api<SimulatorResult>('/api/simulator/run', {
        method: 'POST',
        body: JSON.stringify({ scenario: 'payload_mutation_and_replay', approvalId }),
      })
      setRunResult(next)
      await Promise.all([mutate('/api/approvals'), mutate('/api/overview'), mutate('/api/ledger?page=1&pageSize=10')])
    } catch (cause) {
      setNotice(cause instanceof Error ? cause.message : 'Replay test failed')
    } finally {
      setBusyId('')
    }
  }

  return (
    <div className="page-stack">
      <section className="page-heading">
        <div><span className="eyebrow">HUMAN-IN-THE-LOOP / REVIEW</span><h1>Approval queue</h1><p>Review high-risk tool calls before a payload-bound authorization is issued.</p></div>
        <div className="queue-summary"><span className="queue-count">{pendingCount}</span><span>pending<br />requests</span></div>
      </section>

      <section className="queue-toolbar"><div className="filter-tabs" role="tablist" aria-label="Approval filters">{(['PENDING', 'ALL', 'DECIDED'] as const).map((option) => <button key={option} type="button" role="tab" aria-selected={filter === option} className={filter === option ? 'selected' : ''} onClick={() => setFilter(option)}>{option === 'PENDING' ? `Pending (${pendingCount})` : option === 'ALL' ? 'All requests' : 'Decided'}</button>)}</div><div className="queue-toolbar-meta"><span className="status-indicator" /> Updates in real time</div></section>

      {notice && <div className="notice-message" role="status"><Check size={15} />{notice}<button type="button" aria-label="Dismiss message" onClick={() => setNotice('')}><X size={14} /></button></div>}
      {runResult && <div className="replay-result" role="status"><div className="replay-result-head"><div><Fingerprint size={16} /><strong>Payload mutation & replay test</strong></div><button className="text-button" type="button" onClick={() => setRunResult(null)}>Dismiss</button></div><div className="replay-result-grid">{runResult.calls.map((call, index) => <div className="replay-result-call" key={`${call.toolName}-${index}`}><span className="mono">{call.toolName}</span><strong>{index === 0 ? 'MUTATED PAYLOAD' : index === 1 ? 'EXACT PAYLOAD' : 'REPLAY ATTEMPT'}</strong><span className="decision denied">{call.status} · {responseText(call.response)}</span></div>)}</div></div>}

      {error ? <div className="panel queue-empty">Unable to load approvals: {error.message}</div> : isLoading ? <div className="panel queue-empty"><LoaderCircle size={18} className="spin" /> Loading approval records…</div> : visibleRows.length === 0 ? <div className="panel queue-empty"><CheckCheck size={22} /><strong>{filter === 'PENDING' ? 'Queue is clear' : 'No approval records yet'}</strong><span>{filter === 'PENDING' ? 'New high-risk tool calls will appear here for review.' : 'Run the local refund scenario to create an approval request.'}</span></div> : <div className="approval-list">{visibleRows.map((approval) => <ApprovalCard key={approval.approval_id} approval={approval} busy={busyId === approval.approval_id} onDecision={decide} onReplay={testReplay} />)}</div>}

      <div className="queue-footnote"><ShieldAlert size={15} /><span>Approvals are one-time, payload-bound authorizations. Mutated arguments and replay attempts are rejected by the gateway.</span></div>
    </div>
  )
}

function ApprovalCard({ approval, busy, onDecision, onReplay }: { approval: Approval; busy: boolean; onDecision: (approvalId: string, decision: 'APPROVED' | 'DENIED') => void; onReplay: (approvalId: string) => void }) {
  const payload = payloadSummary(approval.canonical_payload)
  const pending = approval.status === 'PENDING' && approval.expires_at > Date.now()
  const canTestReplay = approval.status === 'APPROVED' && approval.consumed === 0
  return (
    <article className="panel approval-card">
      <div className="approval-card-top"><div className="approval-tool"><div className="approval-icon"><LockKeyhole size={17} /></div><div><span className="eyebrow">TOOL CALL REQUIRES APPROVAL</span><h2>{payload.toolName}</h2></div></div><span className={`approval-status ${approval.status.toLowerCase()}`}><span className="status-indicator" />{approval.status}{approval.consumed ? ' · CONSUMED' : ''}</span></div>
      <div className="approval-reason"><span>POLICY REASON</span><p>{approval.reason}</p><small>Rule <strong>{approval.matched_rule}</strong></small></div>
      <div className="payload-block"><div className="payload-label"><span>CANONICAL PAYLOAD</span><span>SHA-256 · {approval.payload_hash.slice(0, 14)}…</span></div><pre>{JSON.stringify(payload.args, null, 2)}</pre></div>
      <div className="approval-meta"><span><Clock3 size={14} /> Created {formatDate(approval.created_at)}</span><span><Fingerprint size={14} /> {approval.approval_id}</span></div>
      <div className="approval-card-actions">{pending ? <><button className="button button-primary" type="button" disabled={busy} onClick={() => onDecision(approval.approval_id, 'APPROVED')}>{busy ? <LoaderCircle size={15} className="spin" /> : <Check size={15} />} Approve payload</button><button className="button" type="button" disabled={busy} onClick={() => onDecision(approval.approval_id, 'DENIED')}><X size={15} /> Deny request</button><span className="expiry-label">Expires {formatDate(approval.expires_at)}</span></> : canTestReplay ? <><button className="button" type="button" disabled={busy} onClick={() => onReplay(approval.approval_id)}>{busy ? <LoaderCircle size={15} className="spin" /> : <Play size={14} />} Test mutation &amp; replay</button><span className="expiry-label">Approval is bound to the displayed payload.</span></> : <span className="expiry-label">{approval.decided_at ? `Decided ${formatDate(approval.decided_at)}` : approval.status === 'EXPIRED' ? 'Approval window expired' : 'Request is no longer actionable'}</span>}</div>
    </article>
  )
}

function responseText(value: unknown): string {
  if (value && typeof value === 'object' && 'error' in value) {
    const error = (value as { error?: { message?: string } }).error
    return error?.message ?? 'REJECTED'
  }
  const result = value && typeof value === 'object' && 'result' in value ? (value as { result?: { content?: Array<{ text?: string }> } }).result : undefined
  return result?.content?.[0]?.text?.slice(0, 76) ?? 'COMPLETED'
}
