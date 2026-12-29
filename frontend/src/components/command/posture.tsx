"use client";

import { motion } from "motion/react";
import { Counter } from "@/components/ui/counter";
import { OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { SeverityBadge } from "@/components/ui/severity";
import type { Overview } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { ORIGIN_LABEL, type Origin, type Severity } from "@/lib/domain";
import { formatInt } from "@/lib/format";

/** Level bands from the contract: under 10 info, under 30 low, under 55 medium, under 80 high, else critical. */
const BANDS: { from: number; to: number; level: Severity }[] = [
  { from: 0, to: 10, level: "info" },
  { from: 10, to: 30, level: "low" },
  { from: 30, to: 55, level: "medium" },
  { from: 55, to: 80, level: "high" },
  { from: 80, to: 100, level: "critical" },
];

export function Posture({
  overview,
  origin,
  onOrigin,
  counts,
}: {
  overview: Overview | undefined;
  origin: Origin;
  onOrigin: (o: Origin) => void;
  counts: Record<Origin, number> | null;
}) {
  const p = overview?.posture;
  const synthetic = origin !== "live";
  return (
    <Panel className={cn("overflow-hidden", synthetic && "border-[oklch(0.8_0.09_305/0.35)]")} aria-labelledby="posture-title">
      {synthetic ? <div className="dv-hatch pointer-events-none absolute inset-x-0 top-0 h-1.5" aria-hidden /> : null}
      <PanelHeader
        id="posture-title"
        title="Security posture"
        description="Scored from open work of any age, for one origin at a time."
        meta={synthetic ? <OriginStamp origin={origin} /> : null}
      />
      <PanelBody>
        <div className="mb-5">
          <Segmented
            label="Posture for"
            value={origin}
            onChange={onOrigin}
            options={(["live", "simulation", "replay"] as const).map((o) => ({
              value: o,
              label: o === "live" ? "Live network" : ORIGIN_LABEL[o],
              title: counts ? `${formatInt(counts[o])} events in this window` : undefined,
            }))}
          />
        </div>
        {p ? (
          <div className="grid gap-6 sm:grid-cols-[auto_minmax(0,1fr)]" data-testid="posture" data-origin={origin}>
            <div>
              <p className="flex items-baseline gap-1.5">
                <span className="font-display text-[56px] leading-none font-semibold tracking-[-0.03em] text-ink tabular-nums">
                  <Counter value={p.score} />
                </span>
                <span className="text-[14px] text-ink-3">/ 100</span>
              </p>
              <div className="mt-3">
                <SeverityBadge severity={p.level} />
              </div>
            </div>
            <div className="min-w-0">
              <div className="relative mt-2" aria-hidden>
                <div className="flex h-2 gap-[2px]">
                  {BANDS.map((b) => (
                    <span
                      key={b.level}
                      className={cn("h-full first:rounded-l-full last:rounded-r-full", b.level === p.level ? "opacity-100" : "opacity-25")}
                      style={{ width: `${b.to - b.from}%`, background: `var(--dv-sev-${b.level})` }}
                    />
                  ))}
                </div>
                <motion.span
                  className="absolute -top-1 block h-4 w-[3px] -translate-x-1/2 rounded-full bg-ink shadow-[0_0_0_2px_var(--dv-panel)]"
                  initial={false}
                  animate={{ left: `${Math.min(100, Math.max(0, p.score))}%` }}
                  transition={{ duration: 0.6, ease: [0.16, 1, 0.3, 1] }}
                />
                <div className="mt-1.5 flex justify-between font-mono text-[10.5px] text-ink-3">
                  <span>0 calm</span>
                  <span>100 severe</span>
                </div>
              </div>
              <h3 className="mt-4 text-[12.5px] font-medium text-ink-3">What drives the score</h3>
              <ul className="mt-1.5 space-y-1 text-[13.5px] text-ink-2">
                {p.drivers.map((d) => (
                  <li key={d} className="flex gap-2">
                    <span className="mt-[9px] size-1 shrink-0 rounded-full bg-ink-3" aria-hidden />
                    {d}
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ) : (
          <div className="h-[132px] animate-pulse rounded-md bg-[oklch(1_0_0/0.03)]" />
        )}
        <p className="mt-5 text-[11.5px] leading-4 text-ink-3">
          A heuristic, not a measurement: open alerts weighted by severity (low 2, medium 5, high 12, critical 25), plus 5 per open incident and
          10 per critical incident, capped at 100.
        </p>
      </PanelBody>
    </Panel>
  );
}
