"use client";

import { AnimatePresence, motion } from "motion/react";
import Link from "next/link";
import { OriginStamp } from "@/components/ui/origin";
import { SeverityBadge } from "@/components/ui/severity";
import type { Alert } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { ALERT_STATUS_LABEL } from "@/lib/domain";
import { formatClock, formatEndpoint, formatInt } from "@/lib/format";
import { isGap, type FeedRow } from "@/lib/live/feed";

/** Where an alert came from, or the crowd it came from when no single source applies. */
export function alertSource(a: Alert): string {
  return a.src_ip ?? "Many sources";
}

/** v1.3: this is the engine's decision time only; storage and delivery are not in it. */
export function engineDecision(ms: number | null | undefined): string | null {
  if (ms == null) return null;
  return ms < 1 ? "<1 ms" : `${formatInt(Math.round(ms))} ms`;
}

export function AlertFeed({
  rows,
  fresh,
}: {
  rows: FeedRow<Alert>[];
  fresh: Set<string>;
}) {
  return (
    <ol className="divide-y divide-line" aria-label="Alerts, newest first">
      <AnimatePresence initial={false}>
        {rows.map((r) =>
          isGap(r) ? (
            <motion.li
              key={r.id}
              layout="position"
              className="flex items-center gap-3 py-2 text-[12px] text-ink-3"
              initial={{ opacity: 0 }}
              animate={{ opacity: 1 }}
            >
              <span className="h-px flex-1 bg-line-strong" aria-hidden />
              Reconnected at {formatClock(r.ts)}. Rows below were loaded before
              the break; the list above was refetched.
              <span className="h-px flex-1 bg-line-strong" aria-hidden />
            </motion.li>
          ) : (
            <motion.li
              key={r.id}
              layout="position"
              initial={{ opacity: 0, y: -6 }}
              animate={{ opacity: 1, y: 0 }}
              exit={{ opacity: 0 }}
              transition={{ duration: 0.28, ease: [0.16, 1, 0.3, 1] }}
              data-severity={r.severity}
              data-origin={r.origin}
              className="relative"
            >
              <Link
                href={`/incidents?alert=${encodeURIComponent(r.id)}`}
                className={cn(
                  "group grid grid-cols-[auto_minmax(0,1fr)_auto] items-start gap-x-3 gap-y-1.5 rounded-sm py-3 pr-1 pl-3 outline-offset-[-2px] hover:bg-[oklch(1_0_0/0.025)]",
                )}
              >
                <span
                  className={cn(
                    "absolute top-3 bottom-3 left-0 w-[2px] rounded-full transition-opacity duration-1000",
                    fresh.has(r.id) ? "opacity-100" : "opacity-0",
                  )}
                  style={{ background: `var(--dv-sev-${r.severity})` }}
                  aria-hidden
                />
                <SeverityBadge severity={r.severity} />
                <span className="col-span-3 row-start-2 min-w-0 sm:col-span-1 sm:col-start-2 sm:row-start-1">
                  <span className="line-clamp-2 block text-[14px] font-medium text-ink group-hover:text-white sm:truncate">
                    {r.title}
                  </span>
                  <span className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono text-[12px] text-ink-3">
                    <span className="break-all text-ink-2">
                      {alertSource(r)} →{" "}
                      {r.dst_ip
                        ? formatEndpoint(r.dst_ip, r.dst_port)
                        : "many destinations"}
                    </span>
                    <span>{r.rule_id}</span>
                    {engineDecision(r.detection_latency_ms) ? (
                      <span
                        className="whitespace-nowrap"
                        title="Time the engine took to decide, from the last event it needed. Storage and delivery are not included."
                      >
                        engine decision {engineDecision(r.detection_latency_ms)}
                      </span>
                    ) : null}
                  </span>
                </span>
                <span className="col-span-2 col-start-2 row-start-1 flex min-w-0 flex-row-reverse flex-wrap items-center justify-start gap-x-2 gap-y-1 justify-self-end sm:col-span-1 sm:col-start-3 sm:flex-col sm:flex-nowrap sm:items-end sm:gap-1">
                  <span className="font-mono text-[12px] whitespace-nowrap text-ink-3">
                    <span className="font-sans text-ink-4">Raised </span>
                    {formatClock(r.created_at)}
                  </span>
                  <span className="flex items-center gap-1.5">
                    {r.status !== "open" ? (
                      <span className="text-[11.5px] text-ink-3">
                        {ALERT_STATUS_LABEL[r.status]}
                      </span>
                    ) : null}
                    <OriginStamp origin={r.origin} size="xs" />
                  </span>
                </span>
              </Link>
            </motion.li>
          ),
        )}
      </AnimatePresence>
    </ol>
  );
}
