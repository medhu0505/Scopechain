import { Check, Copy } from 'lucide-react';
import { useState } from 'react';

export function getDecisionTone(decision: string): {
  bg: string;
  text: string;
  border: string;
} {
  switch (decision) {
    case 'ALLOW':
    case 'HITL_APPROVED':
    case 'APPROVED':
    case 'VERIFIED':
      return {
        bg: 'bg-emerald-500/10',
        text: 'text-emerald-400',
        border: 'border-emerald-500/25',
      };
    case 'REQUIRE_APPROVAL':
    case 'APPROVAL_PENDING':
    case 'HITL_PENDING':
    case 'PENDING':
      return {
        bg: 'bg-amber-500/10',
        text: 'text-amber-400',
        border: 'border-amber-500/25',
      };
    case 'DENY':
    case 'DENIED':
    case 'HEADER_MISMATCH_DENY':
    case 'HITL_DENIED':
    case 'HITL_EXPIRED':
    case 'HITL_PAYLOAD_MISMATCH':
    case 'HITL_REPLAY_BLOCKED':
    case 'EXPIRED':
    case 'TAMPERED':
    case 'TRUNCATION_DETECTED':
    case 'CHECKPOINT_MISMATCH':
      return {
        bg: 'bg-rose-500/10',
        text: 'text-rose-400',
        border: 'border-rose-500/25',
      };
    default:
      return {
        bg: 'bg-zinc-800/80',
        text: 'text-zinc-300',
        border: 'border-zinc-700',
      };
  }
}

export function StatusPill({
  value,
  label,
}: {
  value: string;
  label?: string;
}) {
  const tone = getDecisionTone(value);
  return (
    <span
      className={`inline-flex items-center rounded border px-2 py-0.5 text-[11px] font-medium tracking-tight whitespace-nowrap shrink-0 tabular-mono ${tone.bg} ${tone.text} ${tone.border}`}
    >
      {label ?? value}
    </span>
  );
}

export function truncateHash(hash: string, prefix = 10, suffix = 6): string {
  if (!hash) return '—';
  if (hash.length <= prefix + suffix + 3) return hash;
  return `${hash.slice(0, prefix)}…${hash.slice(-suffix)}`;
}

export function CopyTextButton({
  value,
  label = 'Copy',
}: {
  value: string;
  label?: string;
}) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation();
        void handleCopy();
      }}
      title={`Copy ${label}`}
      aria-label={`Copy ${label}`}
      className="inline-flex items-center gap-1 rounded border border-zinc-800 bg-[#18181b] px-1.5 py-0.5 text-[11px] text-zinc-400 transition-colors hover:border-zinc-700 hover:text-zinc-100 whitespace-nowrap shrink-0"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-emerald-400" />
          <span className="text-emerald-400">Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

export function formatUtcTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toISOString().replace('T', ' ').slice(0, 19) + 'Z';
  } catch {
    return iso;
  }
}

export function formatCountdown(expiresAtMs: number, nowMs: number): string {
  const remainingSec = Math.max(0, Math.floor((expiresAtMs - nowMs) / 1000));
  const mins = Math.floor(remainingSec / 60);
  const secs = remainingSec % 60;
  return `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;
}
