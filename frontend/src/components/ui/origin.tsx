import { FlaskConical, History } from "lucide-react";
import { cn } from "@/lib/cn";
import { ORIGIN_EXPLAINER, ORIGIN_LABEL, type Origin } from "@/lib/domain";

/**
 * Non-live origin is a stamp: lilac, hatched, with an icon and a word. It never depends on
 * hover or colour alone, so a screenshot cannot pass a simulation off as live traffic.
 * Live data shows nothing by default; pass showLive to mark it explicitly.
 */
export function OriginStamp({
  origin,
  showLive = false,
  className,
  size = "sm",
}: {
  origin: Origin;
  showLive?: boolean;
  className?: string;
  size?: "xs" | "sm";
}) {
  if (origin === "live") {
    if (!showLive) return null;
    return (
      <span
        className={cn(
          "inline-flex shrink-0 items-center gap-1.5 rounded-sm border border-[oklch(0.82_0.12_212/0.3)] px-1.5 font-semibold text-cyan",
          size === "xs" ? "h-5 text-2xs" : "h-6 text-xs",
          className,
        )}
        title={ORIGIN_EXPLAINER.live}
      >
        <span className="size-1.5 rounded-full bg-cyan" aria-hidden />
        Live
      </span>
    );
  }
  const Icon = origin === "simulation" ? FlaskConical : History;
  return (
    <span
      className={cn(
        "dv-hatch inline-flex shrink-0 items-center gap-1 rounded-sm border border-[oklch(0.8_0.09_305/0.55)] px-1.5 font-semibold uppercase tracking-[0.04em] text-origin",
        size === "xs" ? "h-5 text-[10px]" : "h-6 text-[11px]",
        className,
      )}
      title={ORIGIN_EXPLAINER[origin]}
      data-origin={origin}
    >
      <Icon className={size === "xs" ? "size-3" : "size-3.5"} aria-hidden strokeWidth={2} />
      {ORIGIN_LABEL[origin]}
    </span>
  );
}

/**
 * Page-level band, shown whenever what the page displays includes non-live data.
 * `counts` is events by origin (Overview.origins, or the stats message).
 */
export function OriginBand({
  counts,
  className,
}: {
  counts: Partial<Record<Origin, number>> | null | undefined;
  className?: string;
}) {
  if (!counts) return null;
  const sim = counts.simulation ?? 0;
  const rep = counts.replay ?? 0;
  const live = counts.live ?? 0;
  if (sim === 0 && rep === 0) return null;
  const parts: string[] = [];
  if (sim > 0) parts.push(`${sim.toLocaleString("en-GB")} simulated`);
  if (rep > 0) parts.push(`${rep.toLocaleString("en-GB")} replayed`);
  const onlySynthetic = live === 0;
  return (
    <div
      role="note"
      data-testid="origin-band"
      className={cn(
        "dv-hatch flex flex-wrap items-center gap-x-3 gap-y-1 rounded-md border border-[oklch(0.8_0.09_305/0.45)] bg-origin-dim px-3 py-2 text-[13px] text-origin",
        className,
      )}
    >
      <FlaskConical className="size-4 shrink-0" aria-hidden />
      <strong className="font-semibold">
        {onlySynthetic ? "This view contains no live traffic." : "This view mixes live and non-live traffic."}
      </strong>
      <span className="text-[oklch(0.86_0.05_305)]">
        {parts.join(" and ")} {sim + rep === 1 ? "event" : "events"}{live > 0 ? `, ${live.toLocaleString("en-GB")} live` : ""}. Non-live rows carry a stamp.
      </span>
    </div>
  );
}
