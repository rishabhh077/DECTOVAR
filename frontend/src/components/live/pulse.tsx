"use client";

import { useState } from "react";
import { SeverityGlyph } from "@/components/ui/severity";
import type { WsStatsData } from "@/lib/api/types";
import { SEVERITIES, SEVERITY_LABEL } from "@/lib/domain";
import { formatBitrate, formatInt } from "@/lib/format";

export interface Sample {
  t: number;
  eps: number;
}

/** One-series sparkline of events per second; hover reads the value at a point. */
export function Sparkline({ samples, label }: { samples: Sample[]; label: string }) {
  const [hover, setHover] = useState<number | null>(null);
  const W = 160;
  const H = 36;
  if (samples.length < 2) return <div className="h-9 w-full max-w-40 min-w-0 flex-1" aria-hidden />;
  const max = Math.max(1, ...samples.map((s) => s.eps));
  const t0 = samples[0].t;
  const span = Math.max(1, samples[samples.length - 1].t - t0);
  const x = (s: Sample) => ((s.t - t0) / span) * W;
  const y = (s: Sample) => H - 2 - (s.eps / max) * (H - 4);
  const d = samples.map((s, i) => `${i ? "L" : "M"}${x(s).toFixed(1)},${y(s).toFixed(1)}`).join("");
  const h = hover !== null ? samples[hover] : null;
  return (
    <div className="relative min-w-0 flex-1 basis-0" style={{ maxWidth: W }}>
      <svg
        viewBox={`0 0 ${W} ${H}`}
        preserveAspectRatio="none"
        className="block h-9 w-full overflow-visible"
        role="img"
        aria-label={label}
        onPointerMove={(e) => {
          const r = e.currentTarget.getBoundingClientRect();
          const px = ((e.clientX - r.left) / r.width) * span + t0;
          let best = 0;
          samples.forEach((s, i) => {
            if (Math.abs(s.t - px) < Math.abs(samples[best].t - px)) best = i;
          });
          setHover(best);
        }}
        onPointerLeave={() => setHover(null)}
      >
        <path d={`${d}L${W},${H}L0,${H}Z`} fill="var(--dv-emerald)" opacity={0.1} />
        <path d={d} fill="none" stroke="var(--dv-emerald)" strokeWidth={2} strokeLinejoin="round" strokeLinecap="round" />
        {h ? <circle cx={x(h)} cy={y(h)} r={3.5} fill="var(--dv-emerald)" stroke="var(--dv-panel)" strokeWidth={2} /> : null}
      </svg>
      {h ? (
        <span className="dv-sleeve pointer-events-none absolute -top-8 right-0 rounded-sm px-2 py-1 font-mono text-[11.5px] whitespace-nowrap text-ink">
          {formatInt(Math.round(h.eps))}/s · {Math.round((samples[samples.length - 1].t - h.t) / 1000)} s ago
        </span>
      ) : null}
    </div>
  );
}

export function Pulse({
  stats,
  samples,
  source = "live",
  throughputKnown = true,
}: {
  stats: WsStatsData | null;
  samples: Sample[];
  /** "rest": 15-minute averages shown until the live feed sends its first stats. */
  source?: "live" | "rest";
  throughputKnown?: boolean;
}) {
  const avg = source === "rest";
  const open = stats ? SEVERITIES.reduce((t, s) => t + (stats.open_alerts[s] ?? 0), 0) : null;
  return (
    <dl className="grid grid-cols-1 divide-line sm:grid-cols-2 sm:divide-x xl:grid-cols-4" aria-live="off">
      <div className="grid min-w-0 grid-cols-[auto_minmax(0,1fr)] items-end gap-x-4 px-5 py-4">
        <dt className="col-start-1 row-start-1 text-[12.5px] whitespace-nowrap text-ink-3">Events per second{avg ? <AvgNote /> : null}</dt>
        <dd className="col-start-1 row-start-2 mt-1 font-display text-[26px] leading-8 font-semibold text-ink tabular-nums">{stats ? formatInt(Math.round(stats.events_per_second)) : "–"}</dd>
        <dd className="col-start-2 row-span-2 row-start-1 flex justify-end self-end">
          <Sparkline samples={samples.length > 1 ? samples : []} label={`Events per second over the last ${samples.length} updates`} />
        </dd>
      </div>
      <div className="px-5 py-4">
        <dt className="text-[12.5px] text-ink-3">Throughput{avg ? <AvgNote /> : null}</dt>
        <dd className="mt-1 font-display text-[26px] leading-8 font-semibold text-ink tabular-nums">{stats && throughputKnown ? formatBitrate(stats.bytes_per_second * 8) : "–"}</dd>
      </div>
      <div className="px-5 py-4">
        <dt className="text-[12.5px] text-ink-3">Open alerts</dt>
        <dd className="mt-1 flex items-baseline gap-4">
          <span className="font-display text-[26px] leading-8 font-semibold text-ink tabular-nums">{open === null ? "–" : formatInt(open)}</span>
          {stats ? (
            <span className="flex flex-wrap gap-x-3 gap-y-1">
              {(["critical", "high", "medium", "low"] as const).map((s) => (
                <span key={s} className="inline-flex items-center gap-1 text-[12px] text-ink-2" title={`${SEVERITY_LABEL[s]}: ${stats.open_alerts[s] ?? 0}`}>
                  <SeverityGlyph severity={s} />
                  <span className="font-mono tabular-nums">{formatInt(stats.open_alerts[s] ?? 0)}</span>
                  <span className="sr-only">{SEVERITY_LABEL[s]}</span>
                </span>
              ))}
            </span>
          ) : null}
        </dd>
      </div>
      <div className="px-5 py-4">
        <dt className="text-[12.5px] text-ink-3">Open incidents</dt>
        <dd className="mt-1 font-display text-[26px] leading-8 font-semibold text-ink tabular-nums">{stats ? formatInt(stats.open_incidents) : "–"}</dd>
      </div>
    </dl>
  );
}

function AvgNote() {
  return (
    <span className="ml-1.5 text-ink-3" title="15-minute average from the REST API, shown until the live feed reports">
      · 15-min avg
    </span>
  );
}
