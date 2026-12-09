import { Activity, ArrowLeftRight, CheckCheck, CircleHelp, Fingerprint, LogOut, Radio, ShieldCheck } from 'lucide-react'
import type { Overview } from './api'

export type ConsoleRoute = 'traffic' | 'approvals'

const navigation = [
  { id: 'traffic' as const, label: 'Live traffic', icon: Radio, href: '/' },
  { id: 'approvals' as const, label: 'Approval queue', icon: CheckCheck, href: '/approvals' },
]

export function ConsoleShell({
  children,
  active,
  overview,
  connected,
  onNavigate,
  onLogout,
}: {
  children: React.ReactNode
  active: ConsoleRoute
  overview?: Overview
  connected: boolean
  onNavigate: (route: ConsoleRoute) => void
  onLogout: () => void
}) {
  return (
    <div className="console-frame">
      <aside className="sidebar">
        <a className="brand-lockup sidebar-brand" href="/" onClick={(event) => { event.preventDefault(); onNavigate('traffic') }}>
          <div className="brand-mark"><Fingerprint size={21} strokeWidth={1.8} /></div>
          <span>scopechain</span><small>CONSOLE</small>
        </a>
        <div className="workspace-label"><span className="status-indicator" /> LOCAL WORKSPACE</div>
        <nav aria-label="Primary navigation" className="primary-nav">
          <span className="nav-caption">OPERATIONS</span>
          {navigation.map((item) => {
            const Icon = item.icon
            return <a key={item.id} href={item.href} aria-current={active === item.id ? 'page' : undefined} className={`nav-link ${active === item.id ? 'active' : ''}`} onClick={(event) => { event.preventDefault(); onNavigate(item.id) }}><Icon size={17} /><span>{item.label}</span>{item.id === 'approvals' && overview?.pendingApprovals ? <b className="nav-count">{overview.pendingApprovals}</b> : null}</a>
          })}
        </nav>
        <div className="sidebar-lower">
          <div className="integrity-mini"><span className="integrity-icon"><ShieldCheck size={17} /></span><div><strong>Ledger integrity</strong><small>{overview?.ledgerValid ? 'Verified' : 'Awaiting verification'}</small></div><span className={`integrity-dot ${overview?.ledgerValid ? 'is-good' : ''}`} /></div>
          <div className="sidebar-bottom"><button className="nav-link help-link" type="button" title="Scopechain security control plane"><CircleHelp size={17} /><span>About the console</span></button><button className="nav-link logout-link" type="button" onClick={onLogout}><LogOut size={17} /><span>Sign out</span></button></div>
        </div>
        <div className="sidebar-version"><span>v0.1.0</span><span>POLICY GATEWAY</span></div>
      </aside>
      <main className="main-area">
        <header className="topbar">
          <div className="breadcrumb"><span>Operations</span><span className="crumb-slash">/</span><strong>{active === 'traffic' ? 'Live traffic' : 'Approval queue'}</strong></div>
          <div className="topbar-meta"><span className={`connection-pill ${connected ? 'connected' : ''}`}><span className="status-indicator" />{connected ? 'STREAM CONNECTED' : 'RECONNECTING'}</span><span className="protocol-pill"><ArrowLeftRight size={13} /> MCP {overview?.protocolVersion ?? '—'}</span><span className="fingerprint-pill" title={overview?.publicKeyFingerprint ?? 'Loading ledger fingerprint'}><Activity size={14} /> KEY {overview?.publicKeyFingerprint ? overview.publicKeyFingerprint.slice(0, 10).toUpperCase() : '—'}</span></div>
        </header>
        <div className="page-content">{children}</div>
      </main>
    </div>
  )
}
