import { useCallback, useEffect, useState } from 'react'
import useSWR, { mutate } from 'swr'
import { api, fetcher, type Overview, type SessionResponse } from './api'
import { ApprovalsPage } from './approvals-page'
import { LoginGate } from './login-screen'
import { ConsoleShell, type ConsoleRoute } from './shell'
import { TrafficPage } from './traffic-page'
import { useEventStream } from './use-event-stream'

function routeFromLocation(): ConsoleRoute {
  return window.location.pathname === '/approvals' ? 'approvals' : 'traffic'
}

function ConsoleApp() {
  const [route, setRoute] = useState<ConsoleRoute>(routeFromLocation)
  const { data: overview, error: overviewError } = useSWR<Overview>('/api/overview', fetcher, { refreshInterval: 30_000 })
  const refresh = useCallback(() => {
    void Promise.all([mutate('/api/overview'), mutate('/api/approvals'), mutate('/api/ledger?page=1&pageSize=10')])
  }, [])
  const connected = useEventStream(refresh)

  useEffect(() => {
    const handlePopState = () => setRoute(routeFromLocation())
    window.addEventListener('popstate', handlePopState)
    return () => window.removeEventListener('popstate', handlePopState)
  }, [])

  const navigate = useCallback((next: ConsoleRoute) => {
    const href = next === 'approvals' ? '/approvals' : '/'
    if (window.location.pathname !== href) window.history.pushState({}, '', href)
    setRoute(next)
  }, [])

  async function logout() {
    await api<SessionResponse>('/api/auth/logout', { method: 'POST', body: JSON.stringify({}) })
    await mutate('/api/auth/session')
  }

  return (
    <ConsoleShell active={route} overview={overview} connected={connected} onNavigate={navigate} onLogout={() => { void logout() }}>
      {overviewError && <div className="inline-error" role="alert">Unable to refresh console metrics: {overviewError.message}</div>}
      {overview?.demoPasswordActive && <div className="demo-strip"><span className="status-indicator" /><span><strong>Demo mode</strong> · All simulator calls stay on the embedded loopback MCP server.</span><code>demo-admin</code></div>}
      {route === 'traffic' ? <TrafficPage overview={overview} /> : <ApprovalsPage />}
    </ConsoleShell>
  )
}

export function App() {
  return <LoginGate><ConsoleApp /></LoginGate>
}
