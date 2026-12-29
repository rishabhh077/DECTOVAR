"use client";

import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { SeverityGlyph } from "@/components/ui/severity";
import { SEVERITY_LABEL, type Severity, type TimeWindow } from "@/lib/domain";
import { formatClock, formatDate, formatInt } from "@/lib/format";
import { CHART } from "./theme";
import { TooltipCard } from "./tooltip";

export type TrendPoint = { ts: string } & Record<Severity, number>;

/** Stack order from the baseline up: the most severe sits on the axis, where it is easiest to compare. */
export const STACK: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

function tick(ts: string, w: TimeWindow) {
  return w === "7d" || w === "30d" ? formatDate(ts).slice(0, 6) : formatClock(ts).slice(0, 5);
}

export function SeverityLegend({ present }: { present: readonly Severity[] }) {
  return (
    <ul className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-ink-2" aria-label="Legend">
      {STACK.filter((s) => present.includes(s)).map((s) => (
        <li key={s} className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-[2px]" style={{ background: `var(--dv-sev-${s})` }} aria-hidden />
          <SeverityGlyph severity={s} />
          {SEVERITY_LABEL[s]}
        </li>
      ))}
    </ul>
  );
}

export function SeverityTrend({ series, window }: { series: TrendPoint[]; window: TimeWindow }) {
  const present = STACK.filter((s) => series.some((p) => p[s] > 0));
  const shown = present.length ? present : (["high", "medium", "low"] as Severity[]);
  return (
    <div>
      <div className="mb-3">
        <SeverityLegend present={shown} />
      </div>
      <div className="h-[220px] w-full">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={series} margin={{ top: 4, right: 4, bottom: 0, left: 0 }} barCategoryGap="18%" title="Alerts over time, stacked by severity" desc="Left and right arrow keys move between intervals and show their values. The Table view lists every value.">
            <CartesianGrid stroke={CHART.grid} vertical={false} />
            <XAxis dataKey="ts" tickFormatter={(t: string) => tick(t, window)} tick={CHART.tick} axisLine={{ stroke: CHART.axis }} tickLine={false} minTickGap={36} />
            <YAxis allowDecimals={false} tick={CHART.tick} axisLine={false} tickLine={false} width={32} />
            <Tooltip
              cursor={{ fill: "oklch(1 0 0 / 0.04)" }}
              content={({ active, payload }) => {
                if (!active || !payload?.length) return null;
                const p = payload[0].payload as TrendPoint;
                const total = STACK.reduce((t, s) => t + p[s], 0);
                return (
                  <TooltipCard
                    title={`${formatDate(p.ts)} ${formatClock(p.ts)} UTC`}
                    rows={[
                      ...STACK.filter((s) => p[s] > 0).map((s) => ({ label: SEVERITY_LABEL[s], value: formatInt(p[s]), swatch: `var(--dv-sev-${s})` })),
                      { label: "Total", value: formatInt(total) },
                    ]}
                  />
                );
              }}
            />
            {shown.map((s) => (
              <Bar key={s} dataKey={s} stackId="sev" fill={`var(--dv-sev-${s})`} stroke={CHART.surface} strokeWidth={1} maxBarSize={24} isAnimationActive={false} name={SEVERITY_LABEL[s]} />
            ))}
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
