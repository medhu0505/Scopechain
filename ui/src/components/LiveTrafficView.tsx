import {
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronRight,
  Database,
  Globe,
  Loader2,
  Play,
  Repeat,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { Fragment, useState } from 'react';
import { runSimulation } from '../api';
import type {
  ConsoleTab,
  LedgerReceipt,
  OverviewResponse,
  SimulationResponse,
} from '../types';
import {
  CopyTextButton,
  formatUtcTime,
  StatusPill,
  truncateHash,
} from './StatusPill';

interface LiveTrafficViewProps {
  overview: OverviewResponse | null;
  receipts: LedgerReceipt[];
  loading: boolean;
  onRefresh: () => Promise<void>;
  onNavigate: (tab: ConsoleTab) => void;
}

export function LiveTrafficView({
  overview,
  receipts,
  loading,
  onRefresh,
  onNavigate,
}: LiveTrafficViewProps) {
  const [runningScenario, setRunningScenario] = useState<string | null>(null);
  const [simResult, setSimResult] = useState<SimulationResponse | null>(null);
  const [simError, setSimError] = useState<string | null>(null);
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);

  const handleSimulate = async (
    scenario:
      | 'sql_injection'
      | 'webhook_exfil'
      | 'hitl_refund'
      | 'mutation_and_replay',
  ) => {
    setRunningScenario(scenario);
    setSimError(null);
    try {
      const result = await runSimulation(scenario);
      setSimResult(result);
      await onRefresh();
    } catch (err) {
      setSimError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunningScenario(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* 4 Live KPI Cards */}
      <section aria-label="Live enforcement metrics">
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
          <div className="rounded-lg border border-zinc-800 bg-[#111114] p-4">
            <div className="text-xs font-medium text-zinc-400">
              Intercepted Calls
            </div>
            <div className="mt-2 flex items-baseline justify-between gap-2">
              <span className="text-2xl font-semibold text-zinc-100 tabular-mono">
                {overview ? overview.totalReceipts : '—'}
              </span>
              <span className="text-xs text-zinc-500 tabular-mono">
                {overview?.lastSeq ? `seq #${overview.lastSeq}` : 'genesis'}
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-zinc-800 bg-[#111114] p-4">
            <div className="text-xs font-medium text-zinc-400">
              Blocked Attacks
            </div>
            <div className="mt-2 flex items-baseline justify-between gap-2">
              <span className="text-2xl font-semibold text-rose-400 tabular-mono">
                {overview ? overview.blockedCount : '—'}
              </span>
              <span className="text-xs text-zinc-500">
                fail-closed denials
              </span>
            </div>
          </div>

          <button
            type="button"
            onClick={() => onNavigate('approvals')}
            className="rounded-lg border border-zinc-800 bg-[#111114] p-4 text-left transition-colors hover:border-zinc-700 hover:bg-[#151519]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-zinc-400">
                Pending Approvals
              </span>
              <ArrowRight className="h-3.5 w-3.5 text-zinc-500" />
            </div>
            <div className="mt-2 flex items-baseline justify-between gap-2">
              <span
                className={`text-2xl font-semibold tabular-mono ${
                  (overview?.pendingApprovalsCount ?? 0) > 0
                    ? 'text-amber-400'
                    : 'text-zinc-100'
                }`}
              >
                {overview ? overview.pendingApprovalsCount : '—'}
              </span>
              <span className="text-xs text-zinc-500">
                payload-bound HITL
              </span>
            </div>
          </button>

          <button
            type="button"
            onClick={() => onNavigate('ledger')}
            className="rounded-lg border border-zinc-800 bg-[#111114] p-4 text-left transition-colors hover:border-zinc-700 hover:bg-[#151519]"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-zinc-400">
                Ledger Integrity
              </span>
              {overview?.ledgerValid === false ? (
                <ShieldAlert className="h-4 w-4 text-rose-400" />
              ) : (
                <ShieldCheck className="h-4 w-4 text-emerald-400" />
              )}
            </div>
            <div className="mt-2 flex items-center justify-between gap-2">
              {overview ? (
                <StatusPill
                  value={overview.ledgerValid ? 'VERIFIED' : 'TAMPERED'}
                />
              ) : (
                <span className="text-sm text-zinc-500">Checking…</span>
              )}
              <span className="text-xs text-zinc-500">
                Ed25519 + JCS chain
              </span>
            </div>
          </button>
        </div>
      </section>

      {/* One-Click Live Attack Simulator Strip */}
      <section className="rounded-lg border border-zinc-800 bg-[#111114]">
        <div className="flex flex-col gap-3 border-b border-zinc-800 px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              One-Click Live Attack Simulator
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Sends real MCP 2026-07-28 Streamable HTTP requests through{' '}
              <span className="text-zinc-300 tabular-mono">/mcp</span> against
              the local upstream server.
            </p>
          </div>
          {overview?.activeProxyUrl && (
            <div className="text-xs text-zinc-500 tabular-mono whitespace-nowrap shrink-0">
              Target {overview.activeProxyUrl}
            </div>
          )}
        </div>

        <div className="p-5">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4">
            <button
              type="button"
              disabled={runningScenario !== null}
              onClick={() => void handleSimulate('sql_injection')}
              className="flex items-center justify-between gap-3 rounded-md border border-zinc-800 bg-[#18181b] px-4 py-3 text-left text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-600 hover:bg-zinc-800/80 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <span className="flex items-center gap-2.5 min-w-0">
                {runningScenario === 'sql_injection' ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-rose-400" />
                ) : (
                  <Database className="h-4 w-4 shrink-0 text-rose-400" />
                )}
                <span className="truncate">SQL Injection + PG Read</span>
              </span>
              <Play className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            </button>

            <button
              type="button"
              disabled={runningScenario !== null}
              onClick={() => void handleSimulate('webhook_exfil')}
              className="flex items-center justify-between gap-3 rounded-md border border-zinc-800 bg-[#18181b] px-4 py-3 text-left text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-600 hover:bg-zinc-800/80 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <span className="flex items-center gap-2.5 min-w-0">
                {runningScenario === 'webhook_exfil' ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-rose-400" />
                ) : (
                  <Globe className="h-4 w-4 shrink-0 text-rose-400" />
                )}
                <span className="truncate">Webhook Exfil</span>
              </span>
              <Play className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            </button>

            <button
              type="button"
              disabled={runningScenario !== null}
              onClick={() => void handleSimulate('hitl_refund')}
              className="flex items-center justify-between gap-3 rounded-md border border-zinc-800 bg-[#18181b] px-4 py-3 text-left text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-600 hover:bg-zinc-800/80 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <span className="flex items-center gap-2.5 min-w-0">
                {runningScenario === 'hitl_refund' ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-amber-400" />
                ) : (
                  <AlertTriangle className="h-4 w-4 shrink-0 text-amber-400" />
                )}
                <span className="truncate">Trigger $4,500 HITL Refund</span>
              </span>
              <Play className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            </button>

            <button
              type="button"
              disabled={runningScenario !== null}
              onClick={() => void handleSimulate('mutation_and_replay')}
              className="flex items-center justify-between gap-3 rounded-md border border-zinc-800 bg-[#18181b] px-4 py-3 text-left text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-600 hover:bg-zinc-800/80 disabled:cursor-not-allowed disabled:opacity-50"
            >
              <span className="flex items-center gap-2.5 min-w-0">
                {runningScenario === 'mutation_and_replay' ? (
                  <Loader2 className="h-4 w-4 shrink-0 animate-spin text-emerald-400" />
                ) : (
                  <Repeat className="h-4 w-4 shrink-0 text-emerald-400" />
                )}
                <span className="truncate">Run Mutation + Replay Test</span>
              </span>
              <Play className="h-3.5 w-3.5 shrink-0 text-zinc-500" />
            </button>
          </div>

          {simError && (
            <div className="mt-4 flex items-center justify-between gap-4 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
              <span>{simError}</span>
              <button
                type="button"
                onClick={() => onNavigate('approvals')}
                className="font-medium text-rose-200 underline underline-offset-2 whitespace-nowrap shrink-0"
              >
                Open Approval Queue
              </button>
            </div>
          )}

          {simResult && simResult.steps && simResult.steps.length > 0 && (
            <div className="mt-4 space-y-3 border-t border-zinc-800 pt-4">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-medium text-zinc-300">
                  Live Proxy Response ({simResult.steps.length}{' '}
                  {simResult.steps.length === 1 ? 'request' : 'requests'})
                </span>
                {simResult.scenario === 'hitl_refund' && simResult.approvalId && (
                  <button
                    type="button"
                    onClick={() => onNavigate('approvals')}
                    className="inline-flex items-center gap-1.5 rounded border border-amber-500/30 bg-amber-500/10 px-3 py-1 text-xs font-medium text-amber-300 transition-colors hover:bg-amber-500/20 whitespace-nowrap shrink-0"
                  >
                    <span>
                      Review {simResult.approvalId} in Approval Queue
                    </span>
                    <ArrowRight className="h-3.5 w-3.5" />
                  </button>
                )}
              </div>

              <div className="space-y-3">
                {simResult.steps.map((step, idx) => (
                  <div
                    key={`${step.toolName}-${idx}`}
                    className="rounded-md border border-zinc-800 bg-[#09090b] p-3.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-medium text-zinc-100">
                          {step.label}
                        </span>
                        <span className="text-zinc-600">·</span>
                        <span className="text-zinc-400 tabular-mono">
                          {step.toolName}
                        </span>
                        <span className="text-zinc-600">·</span>
                        <span className="text-zinc-400 tabular-mono">
                          HTTP {step.httpStatus}
                        </span>
                        {step.receiptSeqHeader && (
                          <>
                            <span className="text-zinc-600">·</span>
                            <span className="text-zinc-400 tabular-mono">
                              receipt #{step.receiptSeqHeader}
                            </span>
                          </>
                        )}
                      </div>
                      <StatusPill
                        value={step.decisionHeader ?? 'UNKNOWN'}
                        label={`x-scopechain-decision: ${step.decisionHeader ?? 'none'}`}
                      />
                    </div>
                    <pre className="mt-2.5 max-h-48 overflow-auto rounded border border-zinc-800/80 bg-[#111114] p-3 text-[11px] leading-relaxed text-zinc-300 tabular-mono">
                      {JSON.stringify(step.response, null, 2)}
                    </pre>
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </section>

      {/* Real-Time Interception Feed */}
      <section className="rounded-lg border border-zinc-800 bg-[#111114]">
        <div className="flex items-center justify-between gap-4 border-b border-zinc-800 px-5 py-4">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              Real-Time Interception Feed
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Streamed from SQLite via Server-Sent Events. Select any row to
              inspect hash linkage, trace context, and Ed25519 signature.
            </p>
          </div>
          <span className="text-xs text-zinc-500 tabular-mono whitespace-nowrap shrink-0">
            {receipts.length} latest receipts
          </span>
        </div>

        {loading && receipts.length === 0 ? (
          <div className="space-y-2 p-5">
            {[0, 1, 2, 3].map((row) => (
              <div
                key={row}
                className="h-10 animate-pulse rounded bg-zinc-900"
              />
            ))}
          </div>
        ) : receipts.length === 0 ? (
          <div className="px-6 py-12 text-center">
            <p className="text-sm font-medium text-zinc-200">
              No intercepted MCP tool calls recorded yet
            </p>
            <p className="mt-1 text-xs text-zinc-400">
              Run one of the live attack scenarios above or send a JSON-RPC
              tools/call request to <span className="tabular-mono">/mcp</span>.
            </p>
            <button
              type="button"
              onClick={() => void handleSimulate('sql_injection')}
              disabled={runningScenario !== null}
              className="mt-4 inline-flex items-center gap-2 rounded-md border border-zinc-700 bg-zinc-100 px-4 py-2 text-xs font-semibold text-zinc-950 transition-colors hover:bg-white"
            >
              <Play className="h-3.5 w-3.5" />
              <span>Run SQL Injection Simulation</span>
            </button>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 text-zinc-400">
                  <th className="w-8 px-4 py-2.5 font-medium" aria-label="Expand" />
                  <th className="px-3 py-2.5 font-medium">Seq</th>
                  <th className="px-3 py-2.5 font-medium">Timestamp (UTC)</th>
                  <th className="px-3 py-2.5 font-medium">Decision</th>
                  <th className="px-3 py-2.5 font-medium">Tool</th>
                  <th className="px-3 py-2.5 font-medium">Matched Rule</th>
                  <th className="px-3 py-2.5 font-medium">Payload Hash</th>
                  <th className="px-4 py-2.5 font-medium">Approval</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {receipts.slice(0, 40).map((receipt) => {
                  const isExpanded = expandedSeq === receipt.seq;
                  return (
                    <Fragment key={receipt.seq}>
                      <tr
                        onClick={() =>
                          setExpandedSeq(isExpanded ? null : receipt.seq)
                        }
                        className="cursor-pointer transition-colors hover:bg-[#18181b]"
                      >
                        <td className="px-4 py-2.5 text-zinc-500">
                          {isExpanded ? (
                            <ChevronDown className="h-3.5 w-3.5" />
                          ) : (
                            <ChevronRight className="h-3.5 w-3.5" />
                          )}
                        </td>
                        <td className="px-3 py-2.5 font-medium text-zinc-200 tabular-mono">
                          #{receipt.seq}
                        </td>
                        <td className="px-3 py-2.5 text-zinc-400 tabular-mono whitespace-nowrap">
                          {formatUtcTime(receipt.timestamp_utc)}
                        </td>
                        <td className="px-3 py-2.5">
                          <StatusPill value={receipt.decision} />
                        </td>
                        <td className="px-3 py-2.5 font-medium text-zinc-200 tabular-mono">
                          {receipt.tool_name}
                        </td>
                        <td className="px-3 py-2.5 text-zinc-400 tabular-mono">
                          {receipt.matched_rule}
                        </td>
                        <td className="px-3 py-2.5">
                          <div className="flex items-center gap-2">
                            <span className="text-zinc-300 tabular-mono">
                              {truncateHash(receipt.payload_hash, 10, 6)}
                            </span>
                            <CopyTextButton
                              value={receipt.payload_hash}
                              label="hash"
                            />
                          </div>
                        </td>
                        <td className="px-4 py-2.5 text-zinc-400 tabular-mono">
                          {receipt.approval_id ?? '—'}
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-[#09090b]">
                          <td colSpan={8} className="px-5 py-4">
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                              <div className="space-y-1">
                                <div className="text-[11px] font-medium text-zinc-500">
                                  W3C Traceparent
                                </div>
                                <div className="flex items-center gap-2">
                                  <code className="break-all text-zinc-200 tabular-mono">
                                    {receipt.traceparent}
                                  </code>
                                  <CopyTextButton
                                    value={receipt.traceparent}
                                    label="trace"
                                  />
                                </div>
                              </div>

                              <div className="space-y-1">
                                <div className="text-[11px] font-medium text-zinc-500">
                                  RFC 8785 Payload SHA-256
                                </div>
                                <div className="flex items-center gap-2">
                                  <code className="break-all text-zinc-200 tabular-mono">
                                    {receipt.payload_hash}
                                  </code>
                                  <CopyTextButton
                                    value={receipt.payload_hash}
                                    label="payload"
                                  />
                                </div>
                              </div>

                              <div className="space-y-1">
                                <div className="text-[11px] font-medium text-zinc-500">
                                  Hash Chain Link (prev_hash -&gt; curr_hash)
                                </div>
                                <div className="space-y-1 text-[11px] tabular-mono">
                                  <div className="break-all text-zinc-400">
                                    prev: {receipt.prev_hash}
                                  </div>
                                  <div className="break-all text-emerald-400">
                                    curr: {receipt.curr_hash}
                                  </div>
                                </div>
                              </div>

                              <div className="space-y-1">
                                <div className="text-[11px] font-medium text-zinc-500">
                                  Detached Ed25519 Signature (base64)
                                </div>
                                <div className="flex items-start gap-2">
                                  <code className="break-all text-[11px] text-zinc-300 tabular-mono">
                                    {receipt.signature}
                                  </code>
                                  <CopyTextButton
                                    value={receipt.signature}
                                    label="sig"
                                  />
                                </div>
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}
