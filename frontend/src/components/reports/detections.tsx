"use client";

import { useState } from "react";
import { DataTable } from "@/components/charts/chart-frame";
import { TooltipCard } from "@/components/charts/tooltip";
import { engineDecision } from "@/components/live/alert-feed";
import type { RuleDetectionStat } from "@/lib/api/types";
import { formatInt, formatPercent } from "@/lib/format";

/** Alerts per rule, split by how triage ended. Untriaged is what remains. */
export function triageSplit(r: RuleDetectionStat) {
  const fp = Math.max(0, r.false_positives);
  const resolved = Math.max(0, r.resolved);
  return { resolved, fp, untriaged: Math.max(0, r.alerts - resolved - fp) };
}

const SERIES = [
  { key: "untriaged", label: "Not yet triaged", color: "var(--dv-cyan)" },
  { key: "resolved", label: "Resolved", color: "var(--dv-emerald)" },
  { key: "fp", label: "False positive", color: "oklch(0.66 0.012 170)" },
] as const;

export function DetectionsLegend() {
  return (
    <ul
      className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-ink-2"
      aria-label="Legend"
    >
      {SERIES.map((s) => (
        <li key={s.key} className="inline-flex items-center gap-1.5">
          <span
            className="size-2.5 rounded-[2px]"
            style={{ background: s.color }}
            aria-hidden
          />
          {s.label}
        </li>
      ))}
    </ul>
  );
}

/**
 * Horizontal stacked bars on one shared count axis, rule names as direct labels on the
 * left, the false-positive rate as text on the right (it is a ratio, so it gets no axis).
 */
export function DetectionsChart({ rules }: { rules: RuleDetectionStat[] }) {
  const [hover, setHover] = useState<string | null>(null);
  const rows = [...rules].sort((a, b) => b.alerts - a.alerts);
  const max = Math.max(1, ...rows.map((r) => r.alerts));
  return (
    <div className="space-y-3">
      <DetectionsLegend />
      <ul className="space-y-1">
        {rows.map((r) => {
          const s = triageSplit(r);
          const active = hover === r.rule_id;
          return (
            <li
              key={r.rule_id}
              className="relative grid grid-cols-1 items-center gap-x-4 gap-y-1 rounded-sm py-1.5 sm:grid-cols-[minmax(0,220px)_minmax(0,1fr)_96px]"
              onPointerEnter={() => setHover(r.rule_id)}
              onPointerLeave={() => setHover(null)}
            >
              <span
                className="min-w-0 truncate text-[13px] text-ink-2"
                title={r.rule_id}
              >
                {r.name}
              </span>
              <span className="flex items-center gap-2" aria-hidden>
                <span className="flex h-3 min-w-0 flex-1">
                  {SERIES.map((ser, i) => {
                    const v = s[ser.key];
                    if (!v) return null;
                    return (
                      <span
                        key={ser.key}
                        className="h-full first:rounded-l-[4px] last:rounded-r-[4px]"
                        style={{
                          width: `${(v / max) * 100}%`,
                          background: ser.color,
                          marginLeft: i ? 2 : 0,
                          opacity: hover && !active ? 0.45 : 1,
                          transition: "opacity 150ms",
                        }}
                      />
                    );
                  })}
                </span>
                <span className="w-10 shrink-0 font-mono text-[12px] text-ink tabular-nums">
                  {formatInt(r.alerts)}
                </span>
              </span>
              <span className="text-right font-mono text-[12px] text-ink-3 tabular-nums sm:text-ink-2">
                {r.false_positive_rate == null
                  ? "not triaged"
                  : `${formatPercent(r.false_positive_rate)} FP`}
              </span>
              {active ? (
                <div className="absolute top-full left-[30%] z-20 -mt-1">
                  <TooltipCard
                    title={r.name}
                    rows={[
                      { label: "Alerts", value: formatInt(r.alerts) },
                      ...SERIES.map((ser) => ({
                        label: ser.label,
                        value: formatInt(s[ser.key]),
                        swatch: ser.color,
                      })),
                      {
                        label: "False-positive rate",
                        value:
                          r.false_positive_rate == null
                            ? "none triaged"
                            : formatPercent(r.false_positive_rate),
                      },
                      {
                        label: "Median engine decision",
                        value: engineDecision(r.median_latency_ms) ?? "–",
                      },
                    ]}
                  />
                </div>
              ) : null}
            </li>
          );
        })}
      </ul>
      <p className="text-[12px] text-ink-3">
        The false-positive rate is over triaged alerts only, so it reads “not
        triaged” until someone has closed one.
      </p>
    </div>
  );
}

export function DetectionsTable({ rules }: { rules: RuleDetectionStat[] }) {
  return (
    <DataTable
      caption="Detections per rule"
      columns={[
        { key: "name", label: "Rule" },
        { key: "alerts", label: "Alerts", align: "right" },
        { key: "resolved", label: "Resolved", align: "right" },
        { key: "fp", label: "False positives", align: "right" },
        { key: "rate", label: "FP rate", align: "right" },
        { key: "lat", label: "Median engine decision", align: "right" },
      ]}
      rows={rules.map((r) => ({
        name: (
          <span>
            {r.name}{" "}
            <span className="font-mono text-[11.5px] text-ink-3">
              {r.rule_id}
            </span>
          </span>
        ),
        alerts: formatInt(r.alerts),
        resolved: formatInt(r.resolved),
        fp: formatInt(r.false_positives),
        rate:
          r.false_positive_rate == null
            ? "not triaged"
            : formatPercent(r.false_positive_rate),
        lat: engineDecision(r.median_latency_ms) ?? "–",
      }))}
    />
  );
}
