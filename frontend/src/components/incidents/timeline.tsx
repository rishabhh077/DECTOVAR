"use client";

import { motion } from "motion/react";
import { Activity, ArrowRightLeft, MessageSquare, ShieldCheck, UserRound } from "lucide-react";
import Link from "next/link";
import { useMemo, useState } from "react";
import { DataTable } from "@/components/charts/chart-frame";
import { TooltipCard } from "@/components/charts/tooltip";
import { SeverityBadge, SeverityGlyph } from "@/components/ui/severity";
import type { Alert, IncidentDetail } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatClock, formatDateTime, formatDurationS, formatInt } from "@/lib/format";
import { usePrefersReducedMotion } from "@/lib/use-reduced-motion";

export const PROGRESSION_ROWS = 14;

export interface Span {
  alert: Alert;
  start: number;
  end: number;
}

/** Alerts as activity spans in event time, earliest first. Pure, for tests. */
export function progression(alerts: Alert[]): { spans: Span[]; t0: number; t1: number } {
  const spans = alerts
    .map((a) => {
      const start = Date.parse(a.first_seen);
      const end = Math.max(start, Date.parse(a.last_seen));
      return { alert: a, start, end };
    })
    .filter((s) => Number.isFinite(s.start))
    .sort((a, b) => a.start - b.start || b.alert.risk_score - a.alert.risk_score);
  if (spans.length === 0) return { spans, t0: 0, t1: 1 };
  const t0 = spans[0].start;
  const t1 = Math.max(t0 + 1000, ...spans.map((s) => s.end));
  return { spans, t0, t1 };
}

/** Four to six round tick times across [t0, t1]. */
export function timeTicks(t0: number, t1: number): number[] {
  const span = t1 - t0;
  const steps = [1, 5, 10, 15, 30, 60, 120, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400].map((s) => s * 1000);
  const step = steps.find((s) => span / s <= 5) ?? steps[steps.length - 1];
  const out: number[] = [];
  for (let t = Math.ceil(t0 / step) * step; t <= t1; t += step) out.push(t);
  return out;
}

/**
 * Attack progression: one lane per alert, a bar from first to last seen, in event time.
 * It tells the order of the stages; the investigation log below carries every entry as text.
 */
export function AttackProgression({ alerts }: { alerts: Alert[] }) {
  const reduce = usePrefersReducedMotion();
  const { spans, t0, t1 } = useMemo(() => progression(alerts), [alerts]);
  const [hover, setHover] = useState<string | null>(null);
  const shown = spans.slice(0, PROGRESSION_ROWS);
  const ticks = timeTicks(t0, t1);
  const pct = (t: number) => ((t - t0) / (t1 - t0)) * 100;

  if (spans.length === 0) return <p className="text-[13px] text-ink-3">No alerts are linked to this incident.</p>;

  return (
    <div>
      <div className="grid grid-cols-1 gap-y-1 sm:grid-cols-[minmax(0,240px)_minmax(0,1fr)] sm:gap-x-4">
        <div className="hidden sm:block" />
        <div className="relative h-5 text-[11.5px] text-ink-3" aria-hidden>
          {ticks.map((t) => (
            <span
              key={t}
              className={cn(
                "absolute font-mono whitespace-nowrap tabular-nums",
                pct(t) < 8 ? "translate-x-0" : pct(t) > 92 ? "-translate-x-full" : "-translate-x-1/2",
              )}
              style={{ left: `${pct(t)}%` }}
            >
              {formatClock(new Date(t).toISOString())}
            </span>
          ))}
        </div>
        <ol className="contents" aria-label="Alerts in the order they started">
          {shown.map((s, i) => {
            const a = s.alert;
            const left = pct(s.start);
            const width = Math.max(0.8, pct(s.end) - left);
            const active = hover === a.id;
            return (
              <li key={a.id} className="contents">
                <Link
                  href={`/alerts/${a.id}`}
                  className={cn(
                    "flex min-w-0 items-center gap-2 rounded-sm py-1 text-[12.5px] text-ink-2 hover:text-ink",
                    active && "text-ink",
                  )}
                  onPointerEnter={() => setHover(a.id)}
                  onPointerLeave={() => setHover(null)}
                  onFocus={() => setHover(a.id)}
                  onBlur={() => setHover(null)}
                >
                  <span className="w-4 shrink-0 text-right font-mono text-[11px] text-ink-3 tabular-nums">{i + 1}</span>
                  <SeverityGlyph severity={a.severity} />
                  <span className="truncate">{a.title}</span>
                </Link>
                <div
                  className="relative h-7 sm:h-auto"
                  onPointerEnter={() => setHover(a.id)}
                  onPointerLeave={() => setHover(null)}
                  aria-hidden
                >
                  {ticks.map((t) => (
                    <span key={t} className="absolute inset-y-0 w-px bg-[oklch(1_0_0/0.05)]" style={{ left: `${pct(t)}%` }} />
                  ))}
                  <motion.span
                    className="absolute top-1/2 h-2 -translate-y-1/2 rounded-full"
                    style={{
                      left: `${left}%`,
                      width: `${width}%`,
                      minWidth: 8,
                      background: `var(--dv-sev-${a.severity})`,
                      boxShadow: active ? `0 0 0 2px var(--dv-panel), 0 0 0 3px var(--dv-sev-${a.severity})` : "0 0 0 2px var(--dv-panel)",
                      transformOrigin: "left center",
                    }}
                    initial={reduce ? false : { scaleX: 0, opacity: 0 }}
                    animate={{ scaleX: 1, opacity: 1 }}
                    transition={{ duration: 0.6, delay: reduce ? 0 : 0.06 * i, ease: [0.16, 1, 0.3, 1] }}
                  />
                  {active ? (
                    <div
                      className="absolute top-full z-20 mt-1"
                      style={left > 55 ? { right: `${Math.max(0, 100 - left - width)}%` } : { left: `${left}%` }}
                    >
                      <TooltipCard
                        title={a.title}
                        rows={[
                          { label: "First seen", value: formatClock(a.first_seen) },
                          { label: "Last seen", value: formatClock(a.last_seen) },
                          { label: "Active for", value: formatDurationS((s.end - s.start) / 1000) },
                          { label: "Events", value: formatInt(a.event_count) },
                          { label: "Risk", value: `${Math.round(a.risk_score)} / 100` },
                        ]}
                      />
                    </div>
                  ) : null}
                </div>
              </li>
            );
          })}
        </ol>
      </div>
      <p className="mt-3 text-[12px] text-ink-3">
        Event time, UTC, {formatDateTime(new Date(t0).toISOString(), { seconds: false })} to {formatClock(new Date(t1).toISOString())}.
        {spans.length > shown.length ? ` The first ${shown.length} of ${spans.length} alerts are drawn; all are in the table and the log.` : ""}
      </p>
    </div>
  );
}

export function ProgressionTable({ alerts }: { alerts: Alert[] }) {
  const { spans } = progression(alerts);
  return (
    <DataTable
      caption="Alerts in the order they started"
      columns={[
        { key: "n", label: "#", align: "right" },
        { key: "title", label: "Alert" },
        { key: "first", label: "First seen (UTC)" },
        { key: "last", label: "Last seen (UTC)" },
        { key: "events", label: "Events", align: "right" },
      ]}
      rows={spans.map((s, i) => ({
        n: i + 1,
        title: (
          <Link href={`/alerts/${s.alert.id}`} className="inline-flex items-center gap-2 text-ink hover:text-cyan">
            <SeverityGlyph severity={s.alert.severity} />
            {s.alert.title}
          </Link>
        ),
        first: <span className="font-mono tabular-nums">{formatClock(s.alert.first_seen)}</span>,
        last: <span className="font-mono tabular-nums">{formatClock(s.alert.last_seen)}</span>,
        events: <span className="font-mono tabular-nums">{formatInt(s.alert.event_count)}</span>,
      }))}
    />
  );
}

type Entry = IncidentDetail["timeline"][number];

const KIND_ICON = {
  alert: Activity,
  status: ArrowRightLeft,
  note: MessageSquare,
  action: ShieldCheck,
  assignment: UserRound,
} as const;

const KIND_LABEL = { alert: "Alert", status: "Status", note: "Note", action: "Action", assignment: "Assignment" } as const;

/**
 * Investigation log: every timeline entry, oldest first, as text. Alert entries are in event
 * time; analyst entries in wall-clock time; both are UTC and the API orders them.
 */
export function InvestigationLog({ entries }: { entries: Entry[] }) {
  if (entries.length === 0) return <p className="text-[13px] text-ink-3">Nothing has happened on this incident yet.</p>;
  return (
    <ol className="relative" aria-label="Investigation log, oldest first">
      <span className="absolute top-2 bottom-2 left-[11px] w-px bg-line-strong" aria-hidden />
      {entries.map((e) => {
        const Icon = KIND_ICON[e.kind];
        const analyst = e.kind !== "alert";
        return (
          <li key={e.id} className="relative flex gap-3.5 pb-4 last:pb-0">
            <span
              className={cn(
                "relative z-10 mt-0.5 flex size-[23px] shrink-0 items-center justify-center rounded-full border bg-panel",
                analyst ? "border-[oklch(0.76_0.15_162/0.45)] text-emerald" : "border-line-strong text-ink-3",
              )}
              aria-hidden
            >
              <Icon className="size-3" strokeWidth={2} />
            </span>
            <div className="min-w-0 flex-1">
              <p className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px] text-ink-3">
                <time dateTime={e.ts} className="font-mono tabular-nums" title={formatDateTime(e.ts)}>
                  {formatDateTime(e.ts)}
                </time>
                <span>{KIND_LABEL[e.kind]}</span>
                {e.actor ? <span className="text-ink-2">by {e.actor.name}</span> : null}
                {e.severity ? <SeverityBadge severity={e.severity} className="h-5 px-1.5 text-[11px]" /> : null}
              </p>
              {e.kind === "note" && e.title.trim().toLowerCase() === "note" ? null : (
              <p className="mt-0.5 text-[13.5px] leading-5 break-words text-ink">
                {e.alert_id ? (
                  <Link href={`/alerts/${e.alert_id}`} className="hover:text-cyan">
                    {e.title}
                  </Link>
                ) : (
                  e.title
                )}
              </p>
              )}
              {e.detail ? (
                <p className={cn("mt-0.5 leading-5 break-words whitespace-pre-wrap", e.kind === "note" ? "text-[13.5px] text-ink" : "text-[13px] text-ink-2")}>{e.detail}</p>
              ) : null}
            </div>
          </li>
        );
      })}
    </ol>
  );
}
