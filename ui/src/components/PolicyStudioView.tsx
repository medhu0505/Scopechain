import {
  CheckCircle2,
  FlaskConical,
  Loader2,
  RotateCcw,
  Save,
  ShieldAlert,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import { ApiError, dryRunPolicy, fetchPolicy, updatePolicy } from '../api';
import type { PolicyDryRunResponse, PolicyResponse } from '../types';
import { CopyTextButton, StatusPill } from './StatusPill';

interface PolicyStudioViewProps {
  onPolicyReloaded: () => Promise<void>;
}

interface DryRunPreset {
  id: string;
  label: string;
  toolName: string;
  arguments: Record<string, unknown>;
}

const DRY_RUN_PRESETS: DryRunPreset[] = [
  {
    id: 'stacked-drop',
    label: 'Stacked DROP',
    toolName: 'run_sql',
    arguments: { query: 'SELECT * FROM users; DROP TABLE users;--' },
  },
  {
    id: 'pg-read-file',
    label: 'pg_read_file',
    toolName: 'run_sql',
    arguments: { query: "SELECT pg_catalog.pg_read_file('/etc/passwd')" },
  },
  {
    id: 'safe-select',
    label: 'Safe SELECT',
    toolName: 'run_sql',
    arguments: {
      query: 'SELECT id, email FROM customers WHERE active = true LIMIT 10',
    },
  },
  {
    id: 'refund-4500',
    label: '$4,500 Refund',
    toolName: 'issue_refund',
    arguments: { account: 'acct_8492', amount: 4500 },
  },
  {
    id: 'aws-ssrf',
    label: 'AWS Metadata SSRF',
    toolName: 'send_webhook',
    arguments: { url: 'http://169.254.169.254/latest/meta-data/' },
  },
];

const TOOL_OPTIONS = ['run_sql', 'issue_refund', 'send_webhook', 'read_file'];

export function PolicyStudioView({ onPolicyReloaded }: PolicyStudioViewProps) {
  const [policyData, setPolicyData] = useState<PolicyResponse | null>(null);
  const [yamlDraft, setYamlDraft] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(true);
  const [saving, setSaving] = useState<boolean>(false);
  const [saveMessage, setSaveMessage] = useState<string | null>(null);
  const [validationError, setValidationError] = useState<{
    message: string;
    issues: Array<{ path: string; message: string }>;
  } | null>(null);

  // Dry-run state
  const [toolName, setToolName] = useState<string>('run_sql');
  const [argsText, setArgsText] = useState<string>(
    JSON.stringify(
      { query: 'SELECT * FROM users; DROP TABLE users;--' },
      null,
      2,
    ),
  );
  const [evaluating, setEvaluating] = useState<boolean>(false);
  const [dryRunResult, setDryRunResult] = useState<PolicyDryRunResponse | null>(
    null,
  );
  const [dryRunError, setDryRunError] = useState<string | null>(null);

  const loadPolicy = async () => {
    setLoading(true);
    try {
      const data = await fetchPolicy();
      setPolicyData(data);
      setYamlDraft(data.yaml);
      setValidationError(null);
    } catch (err) {
      setValidationError({
        message: err instanceof Error ? err.message : String(err),
        issues: [],
      });
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void loadPolicy();
  }, []);

  const isDirty = policyData !== null && yamlDraft !== policyData.yaml;

  const handleSave = async () => {
    setSaving(true);
    setSaveMessage(null);
    setValidationError(null);
    try {
      const updated = await updatePolicy(yamlDraft);
      setPolicyData(updated);
      setYamlDraft(updated.yaml);
      setSaveMessage('Validated with Zod and hot-reloaded live PolicyEngine.');
      await onPolicyReloaded();
    } catch (err) {
      if (err instanceof ApiError) {
        setValidationError({
          message: err.message,
          issues: err.issues ?? [],
        });
      } else {
        setValidationError({
          message: err instanceof Error ? err.message : String(err),
          issues: [],
        });
      }
    } finally {
      setSaving(false);
    }
  };

  const handleEvaluate = async (
    overrideTool?: string,
    overrideArgs?: Record<string, unknown>,
  ) => {
    const activeTool = (overrideTool ?? toolName).trim();
    setEvaluating(true);
    setDryRunError(null);
    try {
      let parsedArgs: Record<string, unknown>;
      if (overrideArgs) {
        parsedArgs = overrideArgs;
      } else {
        const raw = JSON.parse(argsText) as unknown;
        if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
          throw new Error('Arguments must be a valid JSON object.');
        }
        parsedArgs = raw as Record<string, unknown>;
      }

      const result = await dryRunPolicy(activeTool, parsedArgs);
      setDryRunResult(result);
    } catch (err) {
      setDryRunResult(null);
      setDryRunError(err instanceof Error ? err.message : String(err));
    } finally {
      setEvaluating(false);
    }
  };

  const applyPreset = (preset: DryRunPreset) => {
    setToolName(preset.toolName);
    setArgsText(JSON.stringify(preset.arguments, null, 2));
    void handleEvaluate(preset.toolName, preset.arguments);
  };

  return (
    <div className="grid grid-cols-1 items-start gap-6 lg:grid-cols-12">
      {/* Left Pane: Structured Rules + Editable policy.yaml */}
      <div className="space-y-6 lg:col-span-7">
        {/* Structured Rule Summary */}
        <section className="rounded-lg border border-zinc-800 bg-[#111114]">
          <div className="flex items-center justify-between gap-3 border-b border-zinc-800 px-5 py-4">
            <div>
              <h2 className="text-sm font-semibold text-zinc-100">
                Active Policy Rules
              </h2>
              <p className="mt-0.5 text-xs text-zinc-400">
                Evaluated deterministically from local{' '}
                <span className="tabular-mono text-zinc-300">policy.yaml</span>{' '}
                (default action:{' '}
                <span className="tabular-mono text-zinc-200">
                  {policyData?.policy.default_action ?? 'DENY'}
                </span>
                ).
              </p>
            </div>
            <span className="text-xs text-zinc-500 tabular-mono whitespace-nowrap shrink-0">
              {policyData?.policy.rules.length ?? 0} rules
            </span>
          </div>

          {loading ? (
            <div className="space-y-2 p-5">
              {[0, 1, 2].map((i) => (
                <div
                  key={i}
                  className="h-14 animate-pulse rounded bg-zinc-900"
                />
              ))}
            </div>
          ) : (
            <div className="divide-y divide-zinc-800/80">
              {(policyData?.policy.rules ?? []).map((rule) => (
                <div key={rule.id} className="px-5 py-3.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-xs">
                      <span className="font-semibold text-zinc-100 tabular-mono">
                        {rule.id}
                      </span>
                      <span className="text-zinc-600">·</span>
                      <span className="text-zinc-400 tabular-mono">
                        {rule.evaluator}
                      </span>
                    </div>
                    <div className="flex items-center gap-2 text-[11px]">
                      <span className="text-zinc-500">on violation</span>
                      <StatusPill value={rule.on_violation} />
                    </div>
                  </div>
                  {rule.description && (
                    <p className="mt-1 text-xs text-zinc-400">
                      {rule.description}
                    </p>
                  )}
                  <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[11px] text-zinc-500 tabular-mono">
                    <span>tools:</span>
                    <span className="text-zinc-300">
                      {rule.tools.join(', ')}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Editable policy.yaml */}
        <section className="rounded-lg border border-zinc-800 bg-[#111114]">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-zinc-800 px-5 py-3.5">
            <div className="flex items-center gap-2 text-xs">
              <span className="font-semibold text-zinc-100 tabular-mono">
                policy.yaml
              </span>
              {isDirty && (
                <span className="text-amber-400">· unsaved edits</span>
              )}
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!isDirty || saving}
                onClick={() => {
                  if (policyData) {
                    setYamlDraft(policyData.yaml);
                    setValidationError(null);
                    setSaveMessage(null);
                  }
                }}
                className="inline-flex items-center gap-1.5 rounded-md border border-zinc-800 bg-[#18181b] px-3 py-1.5 text-xs font-medium text-zinc-300 transition-colors hover:border-zinc-700 hover:text-zinc-100 disabled:opacity-40 whitespace-nowrap shrink-0"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                <span>Revert</span>
              </button>
              <button
                type="button"
                disabled={saving || loading}
                onClick={() => void handleSave()}
                className="inline-flex items-center gap-1.5 rounded-md border border-zinc-200 bg-zinc-100 px-3.5 py-1.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-white disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                {saving ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Save className="h-3.5 w-3.5" />
                )}
                <span>Save &amp; Hot-Reload</span>
              </button>
            </div>
          </div>

          <div className="p-4">
            {saveMessage && (
              <div className="mb-3 flex items-center gap-2 rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-2.5 text-xs text-emerald-300">
                <CheckCircle2 className="h-4 w-4 shrink-0" />
                <span>{saveMessage}</span>
              </div>
            )}

            {validationError && (
              <div className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-3 text-xs text-rose-300">
                <div className="flex items-center gap-2 font-semibold">
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                  <span>{validationError.message}</span>
                </div>
                {validationError.issues.length > 0 && (
                  <ul className="mt-2 space-y-1 pl-6 text-[11px] tabular-mono">
                    {validationError.issues.map((issue, idx) => (
                      <li key={idx}>
                        {issue.path ? `${issue.path}: ` : ''}
                        {issue.message}
                      </li>
                    ))}
                  </ul>
                )}
              </div>
            )}

            <textarea
              value={yamlDraft}
              onChange={(e) => {
                setYamlDraft(e.target.value);
                setSaveMessage(null);
              }}
              spellCheck={false}
              aria-label="policy.yaml editor"
              className="h-[460px] w-full resize-y rounded-md border border-zinc-800 bg-[#09090b] p-3.5 text-xs leading-relaxed text-zinc-200 tabular-mono focus:border-zinc-600 focus:outline-none"
            />
          </div>
        </section>
      </div>

      {/* Right Pane: Dry-Run Evaluator */}
      <div className="lg:col-span-5">
        <section className="rounded-lg border border-zinc-800 bg-[#111114]">
          <div className="border-b border-zinc-800 px-5 py-4">
            <div className="flex items-center gap-2">
              <FlaskConical className="h-4 w-4 text-zinc-400" />
              <h2 className="text-sm font-semibold text-zinc-100">
                Policy Dry-Run Evaluator
              </h2>
            </div>
            <p className="mt-0.5 text-xs text-zinc-400">
              Evaluates tool calls against the live PolicyEngine without writing
              receipts or hitting upstream MCP tools.
            </p>
          </div>

          <div className="space-y-4 p-5">
            {/* Quick Presets */}
            <div>
              <div className="mb-2 text-xs font-medium text-zinc-400">
                Quick Presets
              </div>
              <div className="flex flex-wrap gap-2">
                {DRY_RUN_PRESETS.map((preset) => (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => applyPreset(preset)}
                    className="rounded-md border border-zinc-800 bg-[#18181b] px-2.5 py-1.5 text-xs text-zinc-300 transition-colors hover:border-zinc-600 hover:text-zinc-100 whitespace-nowrap shrink-0"
                  >
                    {preset.label}
                  </button>
                ))}
              </div>
            </div>

            {/* Tool Selector */}
            <div>
              <label
                htmlFor="dry-run-tool"
                className="mb-1.5 block text-xs font-medium text-zinc-400"
              >
                MCP Tool Name
              </label>
              <select
                id="dry-run-tool"
                value={toolName}
                onChange={(e) => setToolName(e.target.value)}
                className="w-full rounded-md border border-zinc-800 bg-[#09090b] px-3 py-2 text-xs text-zinc-100 tabular-mono focus:border-zinc-600 focus:outline-none"
              >
                {TOOL_OPTIONS.map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </div>

            {/* JSON Arguments */}
            <div>
              <label
                htmlFor="dry-run-args"
                className="mb-1.5 block text-xs font-medium text-zinc-400"
              >
                Tool Arguments (JSON)
              </label>
              <textarea
                id="dry-run-args"
                value={argsText}
                onChange={(e) => setArgsText(e.target.value)}
                spellCheck={false}
                rows={7}
                className="w-full resize-y rounded-md border border-zinc-800 bg-[#09090b] p-3 text-xs leading-relaxed text-zinc-200 tabular-mono focus:border-zinc-600 focus:outline-none"
              />
            </div>

            <button
              type="button"
              disabled={evaluating}
              onClick={() => void handleEvaluate()}
              className="flex w-full items-center justify-center gap-2 rounded-md border border-zinc-200 bg-zinc-100 px-4 py-2.5 text-xs font-semibold text-zinc-950 transition-colors hover:bg-white disabled:opacity-50"
            >
              {evaluating ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <FlaskConical className="h-3.5 w-3.5" />
              )}
              <span>Evaluate Policy</span>
            </button>

            {dryRunError && (
              <div className="rounded-md border border-rose-500/30 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-300">
                {dryRunError}
              </div>
            )}

            {dryRunResult && (
              <div className="space-y-3 rounded-md border border-zinc-800 bg-[#09090b] p-4">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-zinc-400">
                    Evaluation Verdict
                  </span>
                  <StatusPill value={dryRunResult.verdict} />
                </div>

                <div className="space-y-1 text-xs">
                  <div className="text-[11px] text-zinc-500">Matched Rule</div>
                  <div className="text-zinc-200 tabular-mono">
                    {dryRunResult.matchedRule}
                    {dryRunResult.evaluator
                      ? ` (${dryRunResult.evaluator})`
                      : ''}
                  </div>
                </div>

                <div className="space-y-1 text-xs">
                  <div className="text-[11px] text-zinc-500">Reason</div>
                  <p className="leading-relaxed text-zinc-300">
                    {dryRunResult.reason}
                  </p>
                </div>

                <div className="space-y-1 text-xs">
                  <div className="text-[11px] text-zinc-500">
                    RFC 8785 Payload Hash (SHA-256)
                  </div>
                  <div className="flex items-start gap-2">
                    <code className="break-all text-[11px] text-zinc-200 tabular-mono">
                      {dryRunResult.payloadHash}
                    </code>
                    <CopyTextButton
                      value={dryRunResult.payloadHash}
                      label="hash"
                    />
                  </div>
                </div>

                <div className="space-y-1 text-xs">
                  <div className="text-[11px] text-zinc-500">
                    Canonical JCS String
                  </div>
                  <code className="block break-all rounded border border-zinc-800 bg-[#111114] p-2.5 text-[11px] text-zinc-400 tabular-mono">
                    {dryRunResult.canonicalPayload}
                  </code>
                </div>
              </div>
            )}
          </div>
        </section>
      </div>
    </div>
  );
}
