import {
  Activity,
  FileCode2,
  KeyRound,
  RefreshCw,
  ScrollText,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchApprovals, fetchLedger, fetchOverview } from './api';
import { ApprovalQueueView } from './components/ApprovalQueueView';
import { LedgerVerifierView } from './components/LedgerVerifierView';
import { LiveTrafficView } from './components/LiveTrafficView';
import { PolicyStudioView } from './components/PolicyStudioView';
import { CopyTextButton, truncateHash } from './components/StatusPill';
import type {
  ApprovalRecord,
  ConsoleTab,
  LedgerCheckpoint,
  LedgerReceipt,
  OverviewResponse,
} from './types';

const NAV_ITEMS: Array<{
  id: ConsoleTab;
  label: string;
  subtitle: string;
  icon: typeof Activity;
}> = [
  {
    id: 'traffic',
    label: 'Live Traffic',
    subtitle: 'Simulator & stream',
    icon: Activity,
  },
  {
    id: 'approvals',
    label: 'HITL Approvals',
    subtitle: 'Payload-bound queue',
    icon: ShieldCheck,
  },
  {
    id: 'policy',
    label: 'Policy Studio',
    subtitle: 'YAML & dry-run',
    icon: FileCode2,
  },
  {
    id: 'ledger',
    label: 'Receipt Ledger',
    subtitle: 'Chain & checkpoints',
    icon: ScrollText,
  },
];

const VIEW_TITLES: Record<ConsoleTab, string> = {
  traffic: 'Live Traffic & Attack Simulator',
  approvals: 'HITL Approval Queue',
  policy: 'Policy Studio & Dry-Run Tester',
  ledger: 'Receipt Ledger & Tamper Verifier',
};

export function App() {
  const [activeTab, setActiveTab] = useState<ConsoleTab>('traffic');
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [receipts, setReceipts] = useState<LedgerReceipt[]>([]);
  const [approvals, setApprovals] = useState<ApprovalRecord[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [sseConnected, setSseConnected] = useState<boolean>(false);
  const [refreshToken, setRefreshToken] = useState<number>(0);
  const [cachedCheckpoint, setCachedCheckpoint] =
    useState<LedgerCheckpoint | null>(null);
  const [syncError, setSyncError] = useState<string | null>(null);

  const refreshInFlightRef = useRef<boolean>(false);

  const refreshAll = useCallback(async () => {
    if (refreshInFlightRef.current) return;
    refreshInFlightRef.current = true;
    try {
      const [ov, led, app] = await Promise.all([
        fetchOverview(),
        fetchLedger({ limit: 100 }),
        fetchApprovals(),
      ]);
      setOverview(ov);
      setReceipts(led.receipts);
      setApprovals(app.approvals);
      setRefreshToken((n) => n + 1);
      setSyncError(null);
    } catch (err) {
      setSyncError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
      refreshInFlightRef.current = false;
    }
  }, []);

  useEffect(() => {
    void refreshAll();
  }, [refreshAll]);

  useEffect(() => {
    const source = new EventSource('/api/events');

    const handleConnected = () => {
      setSseConnected(true);
    };

    const handleUpdate = () => {
      setSseConnected(true);
      void refreshAll();
    };

    source.addEventListener('connected', handleConnected);
    source.addEventListener('update', handleUpdate);
    source.onopen = () => {
      setSseConnected(true);
    };
    source.onerror = () => {
      setSseConnected(false);
    };

    return () => {
      source.removeEventListener('connected', handleConnected);
      source.removeEventListener('update', handleUpdate);
      source.close();
    };
  }, [refreshAll]);

  const pendingCount = overview?.pendingApprovalsCount ?? 0;

  return (
    <div className="flex min-h-screen bg-[#09090b] text-zinc-100">
      {/* Left Navigation Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-zinc-800 bg-[#111114] lg:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-zinc-800 px-5">
          <div className="flex h-7 w-7 items-center justify-center rounded-md border border-zinc-700 bg-[#18181b]">
            <Shield className="h-4 w-4 text-zinc-100" />
          </div>
          <span className="text-sm font-semibold tracking-tight text-zinc-100 whitespace-nowrap shrink-0">
            Scopechain
          </span>
        </div>

        <nav aria-label="Console navigation" className="flex-1 space-y-1 p-3">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`flex w-full items-center justify-between gap-2 rounded-md px-3 py-2.5 text-left transition-colors ${
                  isActive
                    ? 'bg-[#18181b] text-zinc-100 border border-zinc-700/80'
                    : 'border border-transparent text-zinc-400 hover:bg-[#18181b]/60 hover:text-zinc-200'
                }`}
              >
                <span className="flex items-center gap-2.5 min-w-0">
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      isActive ? 'text-zinc-100' : 'text-zinc-500'
                    }`}
                  />
                  <span className="min-w-0">
                    <span className="block truncate text-xs font-medium">
                      {item.label}
                    </span>
                    <span className="block truncate text-[11px] text-zinc-500">
                      {item.subtitle}
                    </span>
                  </span>
                </span>
                {item.id === 'approvals' && pendingCount > 0 && (
                  <span className="rounded border border-amber-500/35 bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-semibold text-amber-300 tabular-mono whitespace-nowrap shrink-0">
                    {pendingCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        <div className="border-t border-zinc-800 p-4 text-[11px] text-zinc-500 space-y-1.5">
          <div className="flex items-center justify-between">
            <span>Proxy Endpoint</span>
            <span className="text-zinc-300 tabular-mono">/mcp</span>
          </div>
          <div className="flex items-center justify-between">
            <span>Default Policy</span>
            <span className="text-zinc-300 tabular-mono">
              {overview?.defaultAction ?? 'DENY'}
            </span>
          </div>
          <div className="flex items-center justify-between">
            <span>Active Rules</span>
            <span className="text-zinc-300 tabular-mono">
              {overview?.ruleCount ?? '—'}
            </span>
          </div>
        </div>
      </aside>

      {/* Main Content Shell */}
      <div className="flex min-w-0 flex-1 flex-col">
        {/* Top Status Bar */}
        <header className="sticky top-0 z-20 flex h-14 items-center justify-between gap-4 border-b border-zinc-800 bg-[#111114]/95 px-4 backdrop-blur lg:px-6">
          <div className="flex items-center gap-3 min-w-0">
            <span className="text-sm font-semibold text-zinc-100 lg:hidden whitespace-nowrap shrink-0">
              Scopechain
            </span>
            <span className="text-zinc-700 lg:hidden">/</span>
            <h1 className="truncate text-sm font-semibold text-zinc-100">
              {VIEW_TITLES[activeTab]}
            </h1>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {/* Live SSE Connection Indicator */}
            <div
              className="inline-flex items-center gap-1.5 rounded border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-[11px] text-zinc-300 whitespace-nowrap shrink-0"
              title={
                sseConnected
                  ? 'Connected to live /api/events SSE stream'
                  : 'Reconnecting to /api/events SSE stream'
              }
            >
              <span
                className={`h-2 w-2 rounded-full ${
                  sseConnected ? 'bg-emerald-400' : 'bg-amber-400'
                }`}
              />
              <span>{sseConnected ? 'SSE Live' : 'Reconnecting'}</span>
            </div>

            {/* Ed25519 Public Key Fingerprint Pill */}
            {overview?.publicKeyFingerprint && (
              <div className="hidden md:inline-flex items-center gap-1.5 rounded border border-zinc-800 bg-[#09090b] px-2.5 py-1 text-[11px] text-zinc-300 tabular-mono whitespace-nowrap shrink-0">
                <KeyRound className="h-3 w-3 text-zinc-500" />
                <span>
                  Ed25519 {truncateHash(overview.publicKeyFingerprint, 8, 6)}
                </span>
                <CopyTextButton
                  value={overview.publicKeyFingerprint}
                  label="key"
                />
              </div>
            )}

            {/* MCP Protocol Version Badge */}
            <span className="hidden sm:inline-flex items-center rounded border border-zinc-800 bg-[#18181b] px-2.5 py-1 text-[11px] font-medium text-zinc-300 tabular-mono whitespace-nowrap shrink-0">
              MCP {overview?.mcpProtocolVersion ?? '2026-07-28'}
            </span>

            <button
              type="button"
              onClick={() => void refreshAll()}
              aria-label="Refresh live data"
              title="Refresh live data"
              className="inline-flex h-8 w-8 items-center justify-center rounded border border-zinc-800 bg-[#18181b] text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-100 shrink-0"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
          </div>
        </header>

        {/* Mobile / Compact Navigation Strip */}
        <nav
          aria-label="Compact console navigation"
          className="flex items-center gap-1 overflow-x-auto border-b border-zinc-800 bg-[#111114] px-4 py-2 lg:hidden"
        >
          {NAV_ITEMS.map((item) => {
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setActiveTab(item.id)}
                className={`inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-xs font-medium whitespace-nowrap shrink-0 transition-colors ${
                  isActive
                    ? 'bg-[#18181b] text-zinc-100 border border-zinc-700'
                    : 'text-zinc-400 hover:text-zinc-200'
                }`}
              >
                <span>{item.label}</span>
                {item.id === 'approvals' && pendingCount > 0 && (
                  <span className="rounded bg-amber-500/20 px-1.5 text-[10px] text-amber-300 tabular-mono">
                    {pendingCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Main View Area */}
        <main className="mx-auto w-full max-w-[1440px] flex-1 p-4 lg:p-6">
          {syncError && (
            <div className="mb-4 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
              Backend sync error: {syncError}
            </div>
          )}

          {activeTab === 'traffic' && (
            <LiveTrafficView
              overview={overview}
              receipts={receipts}
              loading={loading}
              onRefresh={refreshAll}
              onNavigate={setActiveTab}
            />
          )}

          {activeTab === 'approvals' && (
            <ApprovalQueueView
              approvals={approvals}
              loading={loading}
              onRefresh={refreshAll}
            />
          )}

          {activeTab === 'policy' && (
            <PolicyStudioView onPolicyReloaded={refreshAll} />
          )}

          {activeTab === 'ledger' && (
            <LedgerVerifierView
              refreshToken={refreshToken}
              cachedCheckpoint={cachedCheckpoint}
              onCacheCheckpoint={setCachedCheckpoint}
              onRefreshOverview={refreshAll}
            />
          )}
        </main>
      </div>
    </div>
  );
}

export default App;
