import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Info,
  Loader2,
  Repeat,
  XCircle,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { decideApproval, runSimulation } from '../api';
import type { ApprovalRecord, SimulationResponse } from '../types';
import {
  CopyTextButton,
  formatCountdown,
  StatusPill,
  truncateHash,
} from './StatusPill';

interface ApprovalQueueViewProps {
  approvals: ApprovalRecord[];
  loading: boolean;
  onRefresh: () => Promise<void>;
}

function prettyCanonicalPayload(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}

export function ApprovalQueueView({
  approvals,
  loading,
  onRefresh,
}: ApprovalQueueViewProps) {
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [busyId, setBusyId] = useState<string | null>(null);
  const [triggering, setTriggering] = useState(false);
  const [replayResults, setReplayResults] = useState<
    Record<string, SimulationResponse>
  >({});
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const pendingApprovals = approvals.filter(
    (item) =>
      item.status === 'PENDING' && item.consumed === 0 && item.expires_at > nowMs,
  );

  const readyToTestApprovals = approvals.filter(
    (item) =>
      item.status === 'APPROVED' &&
      item.consumed === 0 &&
      item.expires_at > nowMs,
  );

  const historyApprovals = approvals.filter(
    (item) =>
      !(
        item.status === 'PENDING' &&
        item.consumed === 0 &&
        item.expires_at > nowMs
      ),
  );

  const handleDecision = async (
    approvalId: string,
    decision: 'APPROVED' | 'DENIED',
  ) => {
    setBusyId(approvalId);
    setActionError(null);
    try {
      await decideApproval(approvalId, decision);
      await onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleTriggerRefund = async () => {
    setTriggering(true);
    setActionError(null);
    try {
      await runSimulation('hitl_refund');
      await onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setTriggering(false);
    }
  };

  const handleTestMutationReplay = async (approvalId: string) => {
    setBusyId(approvalId);
    setActionError(null);
    try {
      const res = await runSimulation('mutation_and_replay', {
        approval_id: approvalId,
      });
      setReplayResults((prev) => ({ ...prev, [approvalId]: res }));
      await onRefresh();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Action Header */}
      <div className="flex flex-col gap-3 rounded-lg border border-zinc-800 bg-[#111114] px-5 py-4 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-sm font-semibold text-zinc-100">
            Payload-Bound HITL Approval Queue
          </h2>
          <p className="mt-0.5 text-xs text-zinc-400">
            Approvals are cryptographically bound to RFC 8785 SHA-256 payload
            hashes and strictly single-use (max_calls=1).
          </p>
        </div>
        <button
          type="button"
          onClick={() => void handleTriggerRefund()}
          disabled={triggering}
          className="inline-flex items-center gap-2 rounded-md border border-zinc-700 bg-[#18181b] px-4 py-2 text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-500 hover:bg-zinc-800 disabled:opacity-50 whitespace-nowrap shrink-0"
        >
          {triggering ? (
            <Loader2 className="h-3.5 w-3.5 animate-spin text-amber-400" />
          ) : (
            <AlertTriangle className="h-3.5 w-3.5 text-amber-400" />
          )}
          <span>Trigger $4,500 HITL Refund</span>
        </button>
      </div>

      {/* Unredacted v0.1 Security Notice */}
      <div className="flex items-start gap-2.5 rounded-lg border border-zinc-800 bg-[#111114] px-4 py-3 text-xs text-zinc-400">
        <Info className="mt-0.5 h-4 w-4 shrink-0 text-zinc-400" />
        <span>
          Scopechain v0.1 stores and displays full canonical tool payloads
          unredacted so operators can verify exact arguments byte-for-byte
          against <span className="text-zinc-200 tabular-mono">payload_hash</span>{' '}
          before authorizing execution.
        </span>
      </div>

      {actionError && (
        <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {actionError}
        </div>
      )}

      {/* Pending Approvals */}
      <section className="space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold text-zinc-300">
            Pending Decisions ({pendingApprovals.length})
          </h3>
        </div>

        {loading && approvals.length === 0 ? (
          <div className="h-40 animate-pulse rounded-lg border border-zinc-800 bg-[#111114]" />
        ) : pendingApprovals.length === 0 ? (
          <div className="rounded-lg border border-zinc-800 bg-[#111114] px-6 py-10 text-center">
            <p className="text-sm font-medium text-zinc-200">
              No pending HITL approvals
            </p>
            <p className="mt-1 text-xs text-zinc-400">
              Trigger a $4,500 refund to observe a live policy pause awaiting
              operator sign-off.
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {pendingApprovals.map((item) => {
              const isBusy = busyId === item.approval_id;
              return (
                <article
                  key={item.approval_id}
                  className="rounded-lg border border-zinc-800 bg-[#111114] p-5"
                >
                  <div className="flex flex-col gap-3 border-b border-zinc-800 pb-4 sm:flex-row sm:items-center sm:justify-between">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <StatusPill value="PENDING" />
                        <span className="text-sm font-semibold text-zinc-100 tabular-mono">
                          {item.tool_name}
                        </span>
                        <span className="text-zinc-600">·</span>
                        <span className="text-xs text-zinc-400 tabular-mono">
                          {item.approval_id}
                        </span>
                      </div>
                      <p className="text-xs text-zinc-400">{item.reason}</p>
                    </div>

                    <div className="flex items-center gap-2 text-xs text-amber-400 tabular-mono whitespace-nowrap shrink-0">
                      <Clock className="h-3.5 w-3.5" />
                      <span>TTL {formatCountdown(item.expires_at, nowMs)}</span>
                    </div>
                  </div>

                  <div className="mt-4 grid grid-cols-1 gap-3 text-xs md:grid-cols-2">
                    <div>
                      <span className="text-[11px] text-zinc-500">
                        Matched Policy Rule
                      </span>
                      <div className="mt-1 text-zinc-200 tabular-mono">
                        {item.matched_rule}
                      </div>
                    </div>
                    <div>
                      <span className="text-[11px] text-zinc-500">
                        SHA-256 Payload Hash
                      </span>
                      <div className="mt-1 flex items-center gap-2">
                        <code className="break-all text-zinc-200 tabular-mono">
                          {item.payload_hash}
                        </code>
                        <CopyTextButton
                          value={item.payload_hash}
                          label="hash"
                        />
                      </div>
                    </div>
                  </div>

                  <div className="mt-4">
                    <div className="mb-1.5 flex items-center justify-between text-[11px] text-zinc-500">
                      <span>Canonical Payload (RFC 8785 JCS — Untruncated)</span>
                      <CopyTextButton
                        value={item.canonical_payload}
                        label="JSON"
                      />
                    </div>
                    <pre className="max-h-72 overflow-auto rounded-md border border-zinc-800 bg-[#09090b] p-3.5 text-xs leading-relaxed text-zinc-200 tabular-mono">
                      {prettyCanonicalPayload(item.canonical_payload)}
                    </pre>
                  </div>

                  <div className="mt-4 flex flex-wrap items-center justify-end gap-2.5 border-t border-zinc-800 pt-4">
                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() =>
                        void handleDecision(item.approval_id, 'DENIED')
                      }
                      className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/30 bg-rose-500/10 px-4 py-2 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      <XCircle className="h-3.5 w-3.5" />
                      <span>Deny</span>
                    </button>

                    <button
                      type="button"
                      disabled={isBusy}
                      onClick={() =>
                        void handleDecision(item.approval_id, 'APPROVED')
                      }
                      className="inline-flex items-center gap-1.5 rounded-md border border-emerald-500/40 bg-emerald-500/15 px-4 py-2 text-xs font-semibold text-emerald-300 transition-colors hover:bg-emerald-500/25 disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      {isBusy ? (
                        <Loader2 className="h-3.5 w-3.5 animate-spin" />
                      ) : (
                        <CheckCircle2 className="h-3.5 w-3.5" />
                      )}
                      <span>Approve Once (max_calls=1)</span>
                    </button>
                  </div>
                </article>
              );
            })}
          </div>
        )}
      </section>

      {/* Approved & Ready for Mutation + Replay Test */}
      {readyToTestApprovals.length > 0 && (
        <section className="space-y-3">
          <h3 className="text-xs font-semibold text-zinc-300">
            Approved &amp; Ready for Single-Use Execution ({readyToTestApprovals.length})
          </h3>
          <div className="space-y-3">
            {readyToTestApprovals.map((item) => {
              const isBusy = busyId === item.approval_id;
              return (
                <div
                  key={item.approval_id}
                  className="flex flex-col gap-3 rounded-lg border border-emerald-500/25 bg-[#111114] p-4 sm:flex-row sm:items-center sm:justify-between"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <StatusPill value="APPROVED" label="APPROVED (READY)" />
                      <span className="font-semibold text-zinc-100 tabular-mono">
                        {item.tool_name}
                      </span>
                      <span className="text-zinc-600">·</span>
                      <span className="text-zinc-400 tabular-mono">
                        {item.approval_id}
                      </span>
                      <span className="text-zinc-600">·</span>
                      <span className="text-zinc-400 tabular-mono">
                        TTL {formatCountdown(item.expires_at, nowMs)}
                      </span>
                    </div>
                    <div className="text-xs text-zinc-400 tabular-mono">
                      payload_hash: {truncateHash(item.payload_hash, 16, 10)}
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={isBusy}
                    onClick={() =>
                      void handleTestMutationReplay(item.approval_id)
                    }
                    className="inline-flex items-center gap-2 rounded-md border border-zinc-700 bg-zinc-100 px-4 py-2 text-xs font-semibold text-zinc-950 transition-colors hover:bg-white disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    {isBusy ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Repeat className="h-3.5 w-3.5" />
                    )}
                    <span>Test Mutation &amp; Replay</span>
                  </button>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Inline Mutation + Replay Test Outcomes */}
      {Object.entries(replayResults).map(([approvalId, result]) => (
        <section
          key={approvalId}
          className="rounded-lg border border-zinc-800 bg-[#111114] p-5"
        >
          <div className="mb-3 flex items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-zinc-100">
              Mutation &amp; Replay Verification Results ({approvalId})
            </h3>
            <span className="text-xs text-zinc-400">
              3 live requests executed against /mcp
            </span>
          </div>
          <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
            {(result.steps ?? []).map((step, i) => (
              <div
                key={`${approvalId}-${i}`}
                className="rounded-md border border-zinc-800 bg-[#09090b] p-3.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-zinc-200">
                    Step {i + 1}
                  </span>
                  <StatusPill value={step.decisionHeader ?? 'UNKNOWN'} />
                </div>
                <p className="mt-1.5 text-[11px] text-zinc-400">{step.label}</p>
                <pre className="mt-2.5 max-h-40 overflow-auto rounded border border-zinc-800/80 bg-[#111114] p-2.5 text-[11px] text-zinc-300 tabular-mono">
                  {JSON.stringify(step.response, null, 2)}
                </pre>
              </div>
            ))}
          </div>
        </section>
      ))}

      {/* Approval History */}
      <section className="rounded-lg border border-zinc-800 bg-[#111114]">
        <div className="flex items-center justify-between border-b border-zinc-800 px-5 py-3.5">
          <h3 className="text-xs font-semibold text-zinc-200">
            Approval History ({historyApprovals.length})
          </h3>
          <span className="text-xs text-zinc-500">
            APPROVED (CONSUMED) · DENIED · EXPIRED
          </span>
        </div>

        {historyApprovals.length === 0 ? (
          <div className="px-5 py-8 text-center text-xs text-zinc-500">
            Decided or expired approvals will appear here.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-zinc-800 text-zinc-400">
                  <th className="px-4 py-2.5 font-medium">Approval ID</th>
                  <th className="px-3 py-2.5 font-medium">Status</th>
                  <th className="px-3 py-2.5 font-medium">Tool</th>
                  <th className="px-3 py-2.5 font-medium">Rule</th>
                  <th className="px-3 py-2.5 font-medium">Payload Hash</th>
                  <th className="px-4 py-2.5 font-medium">Decided By</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {historyApprovals.map((item) => {
                  const statusLabel =
                    item.status === 'APPROVED' && item.consumed === 1
                      ? 'APPROVED (CONSUMED)'
                      : item.status === 'APPROVED'
                        ? 'APPROVED (READY)'
                        : item.status;
                  return (
                    <tr
                      key={item.approval_id}
                      className="transition-colors hover:bg-[#18181b]"
                    >
                      <td className="px-4 py-2.5 text-zinc-200 tabular-mono">
                        {item.approval_id}
                      </td>
                      <td className="px-3 py-2.5">
                        <StatusPill value={item.status} label={statusLabel} />
                      </td>
                      <td className="px-3 py-2.5 font-medium text-zinc-200 tabular-mono">
                        {item.tool_name}
                      </td>
                      <td className="px-3 py-2.5 text-zinc-400 tabular-mono">
                        {item.matched_rule}
                      </td>
                      <td className="px-3 py-2.5">
                        <div className="flex items-center gap-2">
                          <span className="text-zinc-300 tabular-mono">
                            {truncateHash(item.payload_hash, 10, 6)}
                          </span>
                          <CopyTextButton
                            value={item.payload_hash}
                            label="hash"
                          />
                        </div>
                      </td>
                      <td className="px-4 py-2.5 text-zinc-400">
                        {item.decided_by ?? '—'}
                      </td>
                    </tr>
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
