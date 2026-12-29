"use client";

import { Area, AreaChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { formatBytes, formatClock, formatDate, formatInt } from "@/lib/format";
import type { TimeWindow } from "@/lib/domain";
import { CHART } from "./theme";
import { TooltipCard } from "./tooltip";

interface Point {
  ts: string;
  flows: number;
  bytes_in: number;
  bytes_out: number;
}

/** Round up to 1, 2 or 5 × 10^n so the axis reads in whole steps. */
function niceCeil(v: number): number {
  const p = 10 ** Math.floor(Math.log10(v));
  const m = v / p;
  return (m <= 1 ? 1 : m <= 2 ? 2 : m <= 5 ? 5 : 10) * p;
}

function tickTime(ts: string, window: TimeWindow): string {
  if (window === "7d" || window === "30d") return formatDate(ts).slice(0, 6);
  return formatClock(ts).slice(0, 5);
}

/**
 * Bytes per interval, mirrored: sent (out, source → destination) above the baseline and
 * received (in) below it, in one hue. Position carries which is which, and both halves are
 * named on the chart, so no colour pair is needed.
 */
export function TrafficChart({ series, window }: { series: Point[]; window: TimeWindow }) {
  const data = series.map((p) => ({ ...p, out: p.bytes_out, in: -p.bytes_in }));
  const max = niceCeil(Math.max(1, ...series.map((p) => Math.max(p.bytes_in, p.bytes_out))));
  return (
    <div className="relative h-[240px] w-full">
      <span className="pointer-events-none absolute top-1 left-14 z-10 text-[11.5px] text-ink-3">Sent (out)</span>
      <span className="pointer-events-none absolute bottom-7 left-14 z-10 text-[11.5px] text-ink-3">Received (in)</span>
      <ResponsiveContainer width="100%" height="100%">
        <AreaChart data={data} margin={{ top: 14, right: 8, bottom: 6, left: 0 }} title="Traffic over time: bytes sent above the line, received below" desc="Left and right arrow keys move between intervals and show their values. The Table view lists every value.">
          <CartesianGrid stroke={CHART.grid} vertical={false} />
          <XAxis
            dataKey="ts"
            tickFormatter={(t: string) => tickTime(t, window)}
            tick={CHART.tick}
            axisLine={{ stroke: CHART.axis }}
            tickLine={false}
            minTickGap={36}
          />
          <YAxis
            domain={[-max, max]}
            ticks={[-max, -max / 2, 0, max / 2, max]}
            interval={0}
            tickFormatter={(v: number) => formatBytes(Math.abs(v))}
            tick={CHART.tick}
            axisLine={false}
            tickLine={false}
            width={56}
          />
          <ReferenceLine y={0} stroke={CHART.axis} />
          <Tooltip
            cursor={{ stroke: CHART.cursor, strokeWidth: 1 }}
            content={({ active, payload }) => {
              if (!active || !payload?.length) return null;
              const p = payload[0].payload as Point;
              return (
                <TooltipCard
                  title={`${formatDate(p.ts)} ${formatClock(p.ts)} UTC`}
                  rows={[
                    { label: "Sent (out)", value: formatBytes(p.bytes_out) },
                    { label: "Received (in)", value: formatBytes(p.bytes_in) },
                    { label: "Flows", value: formatInt(p.flows) },
                  ]}
                />
              );
            }}
          />
          <Area type="monotone" dataKey="out" stroke={CHART.cyan} strokeWidth={2} fill={CHART.cyan} fillOpacity={0.12} isAnimationActive={false} dot={false} activeDot={{ r: 4, stroke: CHART.surface, strokeWidth: 2 }} />
          <Area type="monotone" dataKey="in" stroke={CHART.cyan} strokeOpacity={0.7} strokeWidth={2} fill={CHART.cyan} fillOpacity={0.06} isAnimationActive={false} dot={false} activeDot={{ r: 4, stroke: CHART.surface, strokeWidth: 2 }} />
        </AreaChart>
      </ResponsiveContainer>
    </div>
  );
}
