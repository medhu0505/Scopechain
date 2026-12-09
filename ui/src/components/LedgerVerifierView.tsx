import {
  ChevronDown,
  ChevronRight,
  Download,
  FileCheck2,
  Loader2,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
} from 'lucide-react';
import { Fragment, useEffect, useRef, useState } from 'react';
import {
  createLedgerCheckpoint,
  fetchLedger,
  runSimulation,
  verifyLedger,
} from '../api';
import type {
  LedgerCheckpoint,
  LedgerListResponse,
  LedgerVerificationResult,
} from '../types';
import {
  CopyTextButton,
  formatUtcTime,
  StatusPill,
  truncateHash,
} from './StatusPill';

interface LedgerVerifierViewProps {
  refreshToken: number;
  cachedCheckpoint: LedgerCheckpoint | null;
  onCacheCheckpoint: (checkpoint: LedgerCheckpoint | null) => void;
  onRefreshOverview: () => Promise<void>;
}

export function LedgerVerifierView({
  refreshToken,
  cachedCheckpoint,
  onCacheCheckpoint,
  onRefreshOverview,
}: LedgerVerifierViewProps) {
  const [ledgerData, setLedgerData] = useState<LedgerListResponse | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [search, setSearch] = useState<string>('');
  const [decisionFilter, setDecisionFilter] = useState<string>('ALL');
  const [toolFilter, setToolFilter] = useState<string>('ALL');
  const [expandedSeq, setExpandedSeq] = useState<number | null>(null);

  const [busyAction, setBusyAction] = useState<string | null>(null);
  const [verifyReport, setVerifyReport] =
    useState<LedgerVerificationResult | null>(null);
  const [statusNote, setStatusNote] = useState<string | null>(null);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  const loadLedger = async () => {
    try {
      const data = await fetchLedger({
        decision: decisionFilter,
        tool: toolFilter,
        q: search,
        limit: 250,
      });
      setLedgerData(data);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadLedger();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [refreshToken, decisionFilter, toolFilter, search]);

  const handleVerifyChain = async () => {
    setBusyAction('verify');
    setErrorBanner(null);
    setStatusNote(null);
    try {
      const report = await verifyLedger();
      setVerifyReport(report);
      await onRefreshOverview();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleExportCheckpoint = async () => {
    setBusyAction('checkpoint');
    setErrorBanner(null);
    setStatusNote(null);
    try {
      const { checkpoint } = await createLedgerCheckpoint();
      onCacheCheckpoint(checkpoint);

      const blob = new Blob([JSON.stringify(checkpoint, null, 2)], {
        type: 'application/json',
      });
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement('a');
      anchor.href = url;
      anchor.download = 'checkpoint.json';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);

      setStatusNote(
        `Signed checkpoint exported & cached at seq #${checkpoint.last_seq} (${truncateHash(checkpoint.last_hash, 10, 6)}).`,
      );
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleVerifyAgainstCheckpoint = async (
    checkpoint: LedgerCheckpoint,
  ) => {
    setBusyAction('verify-checkpoint');
    setErrorBanner(null);
    setStatusNote(null);
    try {
      const report = await verifyLedger(checkpoint);
      setVerifyReport(report);
      await onRefreshOverview();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleUploadCheckpointFile = async (
    file: File | undefined,
  ) => {
    if (!file) return;
    setErrorBanner(null);
    try {
      const text = await file.text();
      const parsed = JSON.parse(text) as LedgerCheckpoint;
      onCacheCheckpoint(parsed);
      await handleVerifyAgainstCheckpoint(parsed);
    } catch (err) {
      setErrorBanner(
        `Failed to parse checkpoint JSON: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  };

  const handleTamperTail = async () => {
    setBusyAction('tamper');
    setErrorBanner(null);
    setStatusNote(null);
    try {
      const result = await runSimulation('tamper_tail');
      const deletedSeq = result.deletedReceipt?.seq;
      setStatusNote(
        `Deleted newest SQLite receipt #${deletedSeq ?? '?'} in dev sandbox. Click "Verify Against Checkpoint" to detect tail truncation.`,
      );
      await Promise.all([loadLedger(), onRefreshOverview()]);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const handleResetSandbox = async () => {
    setBusyAction('reset');
    setErrorBanner(null);
    setVerifyReport(null);
    setStatusNote(null);
    try {
      await runSimulation('reset-demo');
      onCacheCheckpoint(null);
      setExpandedSeq(null);
      setStatusNote(
        'Sandbox receipts, approvals, and cached checkpoint cleared cleanly.',
      );
      await Promise.all([loadLedger(), onRefreshOverview()]);
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyAction(null);
    }
  };

  const receipts = ledgerData?.receipts ?? [];

  return (
    <div className="space-y-6">
      {/* Verification & Checkpoint Toolbar */}
      <section className="rounded-lg border border-zinc-800 bg-[#111114] p-5">
        <div className="flex flex-col gap-4">
          <div>
            <h2 className="text-sm font-semibold text-zinc-100">
              Tamper-Evident Receipt Ledger &amp; Checkpoint Verifier
            </h2>
            <p className="mt-0.5 text-xs text-zinc-400">
              Every decision is RFC 8785 JCS hashed, chained via{' '}
              <span className="tabular-mono text-zinc-300">
                prev_hash -&gt; curr_hash
              </span>
              , and signed with Ed25519.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleVerifyChain()}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-[#18181b] px-3.5 py-2 text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-500 hover:bg-zinc-800 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {busyAction === 'verify' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <ShieldCheck className="h-3.5 w-3.5 text-emerald-400" />
              )}
              <span>Verify Chain</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleExportCheckpoint()}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-200 bg-zinc-100 px-3.5 py-2 text-xs font-semibold text-zinc-950 transition-colors hover:bg-white disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {busyAction === 'checkpoint' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Download className="h-3.5 w-3.5" />
              )}
              <span>Export Signed Checkpoint</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null || !cachedCheckpoint}
              onClick={() => {
                if (cachedCheckpoint) {
                  void handleVerifyAgainstCheckpoint(cachedCheckpoint);
                }
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-700 bg-[#18181b] px-3.5 py-2 text-xs font-medium text-zinc-100 transition-colors hover:border-zinc-500 hover:bg-zinc-800 disabled:opacity-40 whitespace-nowrap shrink-0"
            >
              {busyAction === 'verify-checkpoint' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <FileCheck2 className="h-3.5 w-3.5 text-zinc-300" />
              )}
              <span>Verify Against Checkpoint</span>
            </button>

            <input
              ref={fileInputRef}
              type="file"
              accept=".json,application/json"
              className="hidden"
              onChange={(e) => {
                void handleUploadCheckpointFile(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => fileInputRef.current?.click()}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-[#18181b] px-3 py-2 text-xs font-medium text-zinc-300 transition-colors hover:border-zinc-600 hover:text-zinc-100 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              <Upload className="h-3.5 w-3.5" />
              <span>Upload JSON</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleTamperTail()}
              className="inline-flex items-center gap-1.5 rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2 text-xs font-medium text-rose-300 transition-colors hover:bg-rose-500/20 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {busyAction === 'tamper' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <Trash2 className="h-3.5 w-3.5" />
              )}
              <span>Simulate Tail Truncation</span>
            </button>

            <button
              type="button"
              disabled={busyAction !== null}
              onClick={() => void handleResetSandbox()}
              className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-[#18181b] px-3.5 py-2 text-xs font-medium text-zinc-300 transition-colors hover:border-zinc-600 hover:text-zinc-100 disabled:opacity-50 whitespace-nowrap shrink-0"
            >
              {busyAction === 'reset' ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <RotateCcw className="h-3.5 w-3.5" />
              )}
              <span>Reset Sandbox</span>
            </button>
          </div>
        </div>

        {/* Cached Checkpoint Summary */}
        {cachedCheckpoint && (
          <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-md border border-zinc-800 bg-[#09090b] px-3.5 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-2 text-zinc-400 tabular-mono">
              <span className="font-medium text-zinc-200">
                Cached Checkpoint
              </span>
              <span>·</span>
              <span>last_seq #{cachedCheckpoint.last_seq}</span>
              <span>·</span>
              <span>
                last_hash {truncateHash(cachedCheckpoint.last_hash, 12, 8)}
              </span>
              <span>·</span>
              <span>{formatUtcTime(cachedCheckpoint.timestamp_utc)}</span>
            </div>
            <CopyTextButton
              value={JSON.stringify(cachedCheckpoint, null, 2)}
              label="checkpoint JSON"
            />
          </div>
        )}

        {statusNote && (
          <div className="mt-3 rounded-md border border-zinc-700 bg-[#18181b] px-3.5 py-2.5 text-xs text-zinc-200">
            {statusNote}
          </div>
        )}

        {errorBanner && (
          <div className="mt-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
            {errorBanner}
          </div>
        )}

        {/* Verification Report */}
        {verifyReport && (
          <div
            className={`mt-4 rounded-md border p-4 text-xs ${
              verifyReport.valid
                ? 'border-emerald-500/30 bg-emerald-500/10'
                : 'border-rose-500/35 bg-rose-500/10'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 font-semibold">
                {verifyReport.valid ? (
                  <ShieldCheck className="h-4 w-4 text-emerald-400" />
                ) : (
                  <ShieldAlert className="h-4 w-4 text-rose-400" />
                )}
                <span
                  className={
                    verifyReport.valid ? 'text-emerald-300' : 'text-rose-300'
                  }
                >
                  {verifyReport.valid
                    ? 'Ledger Verification Passed'
                    : 'Ledger Integrity Failure Detected'}
                </span>
              </div>
              <div className="flex items-center gap-2 tabular-mono text-zinc-300">
                <span>{verifyReport.totalReceipts} receipts</span>
                <span>·</span>
                <span>
                  seq {verifyReport.firstSeq ?? 0}–{verifyReport.lastSeq ?? 0}
                </span>
                {verifyReport.checkpointVerified !== undefined && (
                  <>
                    <span>·</span>
                    <StatusPill
                      value={
                        verifyReport.checkpointVerified
                          ? 'VERIFIED'
                          : 'TRUNCATION_DETECTED'
                      }
                      label={
                        verifyReport.checkpointVerified
                          ? 'CHECKPOINT OK'
                          : 'CHECKPOINT FAILED'
                      }
                    />
                  </>
                )}
              </div>
            </div>

            {verifyReport.errors.length > 0 && (
              <div className="mt-3 space-y-2 border-t border-rose-500/20 pt-3">
                {verifyReport.errors.map((err, idx) => (
                  <div
                    key={`${err.code}-${err.seq}-${idx}`}
                    className="flex flex-wrap items-start gap-2 text-rose-200"
                  >
                    <StatusPill value={err.code} />
                    <span className="tabular-mono text-rose-300">
                      seq #{err.seq}:
                    </span>
                    <span>{err.message}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </section>

      {/* Search & Filter Bar + Receipt Table */}
      <section className="rounded-lg border border-zinc-800 bg-[#111114]">
        <div className="flex flex-col gap-3 border-b border-zinc-800 px-5 py-4 md:flex-row md:items-center md:justify-between">
          <div className="relative flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-zinc-500" />
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by hash, tool, rule, traceparent, or seq…"
              aria-label="Search receipts"
              className="w-full rounded-md border border-zinc-800 bg-[#09090b] py-2 pl-9 pr-3 text-xs text-zinc-100 placeholder:text-zinc-500 focus:border-zinc-600 focus:outline-none"
            />
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <select
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
              aria-label="Filter by decision"
              className="rounded-md border border-zinc-800 bg-[#09090b] px-3 py-2 text-xs text-zinc-200 tabular-mono focus:border-zinc-600 focus:outline-none"
            >
              <option value="ALL">All Decisions</option>
              {(ledgerData?.decisions ?? []).map((d) => (
                <option key={d} value={d}>
                  {d}
                </option>
              ))}
            </select>

            <select
              value={toolFilter}
              onChange={(e) => setToolFilter(e.target.value)}
              aria-label="Filter by tool"
              className="rounded-md border border-zinc-800 bg-[#09090b] px-3 py-2 text-xs text-zinc-200 tabular-mono focus:border-zinc-600 focus:outline-none"
            >
              <option value="ALL">All Tools</option>
              {(ledgerData?.tools ?? []).map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>

            <span className="pl-1 text-xs text-zinc-500 tabular-mono whitespace-nowrap shrink-0">
              {ledgerData?.filteredCount ?? 0} / {ledgerData?.total ?? 0}
            </span>
          </div>
        </div>

        {loading && receipts.length === 0 ? (
          <div className="space-y-2 p-5">
            {[0, 1, 2, 3].map((i) => (
              <div
                key={i}
                className="h-10 animate-pulse rounded bg-zinc-900"
              />
            ))}
          </div>
        ) : receipts.length === 0 ? (
          <div className="px-6 py-12 text-center text-xs text-zinc-400">
            No ledger receipts match the current filter.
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
                  <th className="px-3 py-2.5 font-medium">Rule</th>
                  <th className="px-3 py-2.5 font-medium">
                    prev_hash -&gt; curr_hash
                  </th>
                  <th className="px-4 py-2.5 text-right font-medium">Signed</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-zinc-800/80">
                {receipts.map((receipt) => {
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
                        <td className="px-3 py-2.5 text-zinc-400 tabular-mono whitespace-nowrap">
                          <span>{truncateHash(receipt.prev_hash, 8, 4)}</span>
                          <span className="mx-1.5 text-zinc-600">-&gt;</span>
                          <span className="text-zinc-200">
                            {truncateHash(receipt.curr_hash, 8, 4)}
                          </span>
                        </td>
                        <td className="px-4 py-2.5 text-right">
                          <span
                            title="Signed with Ed25519"
                            className="inline-flex items-center gap-1 text-emerald-400 tabular-mono"
                          >
                            <ShieldCheck className="h-3.5 w-3.5" />
                            <span>Ed25519</span>
                          </span>
                        </td>
                      </tr>

                      {isExpanded && (
                        <tr className="bg-[#09090b]">
                          <td colSpan={8} className="px-5 py-4">
                            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 text-xs">
                              <div>
                                <div className="text-[11px] text-zinc-500">
                                  prev_hash
                                </div>
                                <code className="mt-0.5 block break-all text-[11px] text-zinc-400 tabular-mono">
                                  {receipt.prev_hash}
                                </code>
                              </div>
                              <div>
                                <div className="text-[11px] text-zinc-500">
                                  curr_hash
                                </div>
                                <div className="mt-0.5 flex items-start gap-2">
                                  <code className="break-all text-[11px] text-emerald-400 tabular-mono">
                                    {receipt.curr_hash}
                                  </code>
                                  <CopyTextButton
                                    value={receipt.curr_hash}
                                    label="hash"
                                  />
                                </div>
                              </div>
                              <div>
                                <div className="text-[11px] text-zinc-500">
                                  payload_hash / traceparent
                                </div>
                                <code className="mt-0.5 block break-all text-[11px] text-zinc-300 tabular-mono">
                                  {receipt.payload_hash}
                                </code>
                                <code className="mt-1 block break-all text-[11px] text-zinc-500 tabular-mono">
                                  {receipt.traceparent}
                                </code>
                              </div>
                              <div>
                                <div className="text-[11px] text-zinc-500">
                                  Ed25519 signature (base64)
                                </div>
                                <div className="mt-0.5 flex items-start gap-2">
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
