import { cn } from "@/lib/cn";
import { formatMeasure } from "@/lib/format";

export interface Observation {
  key: string;
  label: string;
  observed: number | string;
  threshold: number | string | null;
  unit: string | null;
}

export interface RiskFactor {
  label: string;
  points: number;
}

/**
 * Observed against threshold, one row per observation. When both are numbers, a scale
 * shows the threshold as a tick and the observed value as a bar that crosses it.
 * All values render as text (they can contain attacker-controlled strings).
 */
export function ObservationTable({ observations, className }: { observations: Observation[]; className?: string }) {
  if (observations.length === 0) {
    return <p className="text-[13px] text-ink-3">No measured observations were stored with this alert.</p>;
  }
  return (
    <table className={cn("w-full border-collapse text-[13px]", className)}>
      <caption className="sr-only">Observed values against the thresholds that applied</caption>
      <thead>
        <tr className="text-left text-[12px] text-ink-3">
          <th scope="col" className="pb-2 font-medium">Measure</th>
          <th scope="col" className="pb-2 pl-4 text-right font-medium">Observed</th>
          <th scope="col" className="pb-2 pl-6 text-right font-medium">Threshold</th>
          <th scope="col" className="hidden w-[34%] pb-2 pl-5 font-medium sm:table-cell">
            <span className="sr-only">Comparison</span>
          </th>
        </tr>
      </thead>
      <tbody>
        {observations.map((o) => {
          const numeric = typeof o.observed === "number" && typeof o.threshold === "number" && o.threshold > 0;
          const over = numeric && (o.observed as number) >= (o.threshold as number);
          const max = numeric ? Math.max(o.observed as number, (o.threshold as number) * 1.25) : 0;
          return (
            <tr key={o.key} className="border-t border-line align-middle">
              <th scope="row" className="py-2.5 pr-3 text-left font-normal text-ink-2">
                {o.label}
              </th>
              <td className={cn("py-2.5 text-right font-mono tabular-nums", over ? "text-sev-high" : "text-ink")}>
                {formatMeasure(o.observed, o.unit)}
              </td>
              <td className="py-2.5 pl-6 text-right font-mono text-ink-3 tabular-nums">
                {o.threshold == null ? "none" : formatMeasure(o.threshold, o.unit)}
              </td>
              <td className="hidden py-2.5 pl-5 sm:table-cell" aria-hidden>
                {numeric ? (
                  <span className="relative block h-2 rounded-full bg-[oklch(1_0_0/0.06)]">
                    <span
                      className={cn("absolute inset-y-0 left-0 rounded-full", over ? "bg-sev-high" : "bg-cyan")}
                      style={{ width: `${Math.min(100, ((o.observed as number) / max) * 100)}%` }}
                    />
                    <span
                      className="absolute -top-1 -bottom-1 w-px bg-ink"
                      style={{ left: `${((o.threshold as number) / max) * 100}%` }}
                    />
                  </span>
                ) : null}
              </td>
            </tr>
          );
        })}
      </tbody>
    </table>
  );
}

const FACTOR_TONES = [
  "bg-[oklch(0.72_0.18_45)]",
  "bg-[oklch(0.8_0.15_72)]",
  "bg-[oklch(0.74_0.025_255)]",
  "bg-[oklch(0.86_0.12_98)]",
  "bg-[oklch(0.62_0.02_255)]",
];

/** The risk score taken apart: named factors and their points, as a stacked bar and a list. */
export function RiskBreakdown({ factors, score, className }: { factors: RiskFactor[]; score: number; className?: string }) {
  const total = factors.reduce((s, f) => s + Math.max(0, f.points), 0);
  const capped = total > 100;
  return (
    <div className={className}>
      <div className="flex h-2.5 overflow-hidden rounded-full bg-[oklch(1_0_0/0.06)]" aria-hidden>
        {factors.map((f, i) => (
          <span
            key={f.label}
            className={cn("h-full border-r border-panel last:border-r-0", FACTOR_TONES[i % FACTOR_TONES.length])}
            style={{ width: `${(Math.max(0, f.points) / Math.max(100, total)) * 100}%` }}
          />
        ))}
      </div>
      <ul className="mt-3 space-y-1.5 text-[13px]">
        {factors.map((f, i) => (
          <li key={f.label} className="flex items-center gap-2.5">
            <span className={cn("size-2 shrink-0 rounded-[2px]", FACTOR_TONES[i % FACTOR_TONES.length])} aria-hidden />
            <span className="flex-1 text-ink-2">{f.label}</span>
            <span className="font-mono text-ink tabular-nums">+{f.points}</span>
          </li>
        ))}
        <li className="flex items-center gap-2.5 border-t border-line pt-1.5">
          <span className="flex-1 font-medium text-ink">Risk score</span>
          <span className="font-mono font-medium text-ink tabular-nums">
            {Math.round(score)}
            {capped ? <span className="ml-1 text-ink-3">(capped at 100)</span> : null}
          </span>
        </li>
      </ul>
    </div>
  );
}
