import { cn } from "@/lib/cn";
import { SEVERITY_LABEL, SEVERITY_RANK, type Severity } from "@/lib/domain";

const TEXT: Record<Severity, string> = {
  info: "text-sev-info",
  low: "text-sev-low",
  medium: "text-sev-medium",
  high: "text-sev-high",
  critical: "text-sev-critical",
};

const BG: Record<Severity, string> = {
  info: "bg-[oklch(0.74_0.025_255/0.12)] border-[oklch(0.74_0.025_255/0.3)]",
  low: "bg-[oklch(0.86_0.12_98/0.1)] border-[oklch(0.86_0.12_98/0.28)]",
  medium: "bg-[oklch(0.8_0.15_72/0.11)] border-[oklch(0.8_0.15_72/0.3)]",
  high: "bg-[oklch(0.72_0.18_45/0.13)] border-[oklch(0.72_0.18_45/0.36)]",
  critical: "bg-[oklch(0.66_0.215_22/0.16)] border-[oklch(0.66_0.215_22/0.5)]",
};

export function severityTextClass(s: Severity): string {
  return TEXT[s];
}

/**
 * Severity glyph: four pips, filled up to the rank. Info is four hollow pips; critical is
 * four filled pips inside a frame. Reads in greyscale and for colour-blind viewers.
 */
export function SeverityGlyph({ severity, className }: { severity: Severity; className?: string }) {
  const rank = SEVERITY_RANK[severity];
  return (
    <svg viewBox="0 0 18 12" className={cn("h-3 w-[18px] shrink-0", TEXT[severity], className)} aria-hidden>
      {severity === "critical" ? (
        <rect x="0.5" y="0.5" width="17" height="11" rx="2" fill="none" stroke="currentColor" strokeOpacity="0.7" />
      ) : null}
      {[0, 1, 2, 3].map((i) => {
        const h = 3 + i * 1.5;
        const x = 2.5 + i * 3.5;
        const y = 9.5 - h;
        const filled = i < rank;
        return (
          <rect
            key={i}
            x={x}
            y={y}
            width="2.2"
            height={h}
            rx="0.6"
            fill={filled ? "currentColor" : "none"}
            stroke="currentColor"
            strokeOpacity={filled ? 1 : 0.55}
            strokeWidth="0.8"
          />
        );
      })}
    </svg>
  );
}

export function SeverityBadge({
  severity,
  className,
  compact = false,
}: {
  severity: Severity;
  className?: string;
  compact?: boolean;
}) {
  return (
    <span
      className={cn(
        "inline-flex h-6 shrink-0 items-center gap-1.5 rounded-sm border px-2 text-xs font-semibold",
        TEXT[severity],
        BG[severity],
        className,
      )}
      data-severity={severity}
    >
      <SeverityGlyph severity={severity} />
      {compact ? <span className="sr-only">{SEVERITY_LABEL[severity]}</span> : SEVERITY_LABEL[severity]}
    </span>
  );
}

/** Risk 0–100 as a number with a hairline meter; colour follows the severity bands. */
export function RiskScore({ score, className }: { score: number; className?: string }) {
  const s = Math.max(0, Math.min(100, Math.round(score)));
  const sev: Severity = s >= 85 ? "critical" : s >= 65 ? "high" : s >= 40 ? "medium" : s >= 20 ? "low" : "info";
  return (
    <span className={cn("inline-flex items-center gap-2", className)} title={`Risk score ${s} of 100`}>
      <span className={cn("font-mono text-[13px] tabular-nums", TEXT[sev])}>{s}</span>
      <span className="relative h-1 w-10 overflow-hidden rounded-full bg-[oklch(1_0_0/0.08)]" aria-hidden>
        <span className="absolute inset-y-0 left-0 rounded-full bg-current" style={{ width: `${s}%`, color: `var(--dv-sev-${sev})` }} />
      </span>
      <span className="sr-only">Risk score {s} of 100</span>
    </span>
  );
}
