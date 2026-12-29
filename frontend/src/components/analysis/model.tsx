"use client";

import { Check, Copy, TerminalSquare } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { DataTable } from "@/components/charts/chart-frame";
import { TooltipCard } from "@/components/charts/tooltip";
import { Button } from "@/components/ui/button";
import { OriginStamp } from "@/components/ui/origin";
import type { Anomaly, ModelInfo, ScoreDistribution } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatClock, formatDateTime, formatEndpoint, formatInt, formatPercent } from "@/lib/format";
import { ScrollRegion } from "@/components/ui/scroll-region";

export function CopyCommand({ command }: { command: string }) {
  const [done, setDone] = useState(false);
  return (
    <div className="flex items-start overflow-hidden rounded-md border border-line-strong bg-sunken">
      <code className="min-w-0 flex-1 px-3.5 py-2.5 font-mono text-[13px] leading-6 whitespace-pre-wrap text-ink [overflow-wrap:anywhere]">{command}</code>
      <Button
        variant="quiet"
        size="sm"
        className="m-1.5 shrink-0"
        icon={done ? <Check className="size-3.5" aria-hidden /> : <Copy className="size-3.5" aria-hidden />}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(command);
            setDone(true);
            setTimeout(() => setDone(false), 2000);
          } catch {
            setDone(false);
          }
        }}
      >
        {done ? "Copied" : "Copy command"}
      </Button>
    </div>
  );
}

/** The model as the API reports it. Not trained: why, and the command; no figures of any kind. */
export function ModelState({ m }: { m: ModelInfo }) {
  if (m.status === "not_trained") {
    return (
      <div className="space-y-4">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-md border border-line-strong bg-sunken text-ink-2">
            <TerminalSquare className="size-4.5" aria-hidden />
          </span>
          <div className="min-w-0">
            <p className="text-[15px] font-semibold text-ink">The model is not trained</p>
            <p className="mt-1 max-w-[72ch] text-[13.5px] leading-6 text-ink-2">{m.reason ?? "The API reports no trained model and gives no reason."}</p>
          </div>
        </div>
        {m.train_command ? (
          <div>
            <p className="mb-1.5 text-[12.5px] text-ink-3">Training command, on the API host</p>
            <CopyCommand command={m.train_command} />
          </div>
        ) : null}
        <p className="text-[13px] leading-6 text-ink-3">
          Until it is trained no flow gets an anomaly score, so there is no score distribution, no anomaly list and no model evaluation to show. Rule-based detection runs
          without it.
        </p>
      </div>
    );
  }
  return (
    <dl className="grid grid-cols-2 gap-x-6 gap-y-2 text-[13px] sm:grid-cols-4">
      <Fact k="Model" v={<span className="font-mono">{m.name} v{m.version}</span>} />
      <Fact k="Trained" v={formatDateTime(m.trained_at, { seconds: false })} />
      <Fact k="Training rows" v={<span className="font-mono">{formatInt(m.training_rows)}</span>} />
      <Fact k="Threshold" v={<span className="font-mono">{m.threshold?.toFixed(3) ?? "–"}</span>} />
      {m.dataset ? <Fact k="Dataset" v={<span className="font-mono">{m.dataset}</span>} className="col-span-2 sm:col-span-4" /> : null}
    </dl>
  );
}

function Fact({ k, v, className }: { k: string; v: React.ReactNode; className?: string }) {
  return (
    <div className={className}>
      <dt className="text-[12px] text-ink-3">{k}</dt>
      <dd className="mt-0.5 text-ink">{v}</dd>
    </div>
  );
}

export function FeatureList({ features }: { features: ModelInfo["features"] }) {
  return (
    <ul className="grid grid-cols-1 gap-x-6 sm:grid-cols-2">
      {features.map((f) => (
        <li key={f.name} className="border-b border-line py-2">
          <span className="block font-mono text-[12.5px] text-ink">{f.name}</span>
          <span className="block text-[12.5px] leading-5 text-ink-3">{f.description}</span>
        </li>
      ))}
    </ul>
  );
}

// --- Score distribution, only drawn once the model is trained. ---

const BELOW = "var(--dv-ink-3)";
const ABOVE = "var(--dv-cyan)";
/** The bin the threshold falls inside holds flows on both sides, so it gets its own look and claims neither. */
const CONTAINS = "repeating-linear-gradient(135deg, var(--dv-cyan) 0 3px, var(--dv-ink-3) 3px 6px)";

export type BinSide = "below" | "above" | "contains";
type Bin = ScoreDistribution["bins"][number];

/**
 * Where a bin sits against the threshold. Bins are half-open [from, to), the last one closed. A threshold on a
 * bin's lower edge puts the whole bin at or above; on its upper edge, the whole bin below (except the last bin,
 * whose top score equals `to`).
 */
export function binSide(b: Bin, t: number, isLast = false): BinSide {
  if (b.from >= t) return "above";
  if (b.to < t || (b.to === t && !isLast)) return "below";
  return "contains";
}

const SIDE_LABEL: Record<BinSide, string> = { below: "below", above: "at or above", contains: "contains the threshold" };

/** The threshold's position across the drawn bins: inside its own bin, in proportion. Bars are equal width. */
export function thresholdPosition(bins: Bin[], t: number): number | null {
  if (!bins.length) return null;
  if (t <= bins[0].from) return 0;
  const i = bins.findIndex((b, k) => t < b.to || k === bins.length - 1);
  const b = bins[i];
  const within = b.to > b.from ? Math.min(1, Math.max(0, (t - b.from) / (b.to - b.from))) : 0;
  return ((i + within) / bins.length) * 100;
}

/**
 * `flaggedCount` is the anomaly list's total for the same window and origin: the API's own count of flows at or
 * above the threshold. Bins cannot give it, because the bin holding the threshold is split. Null while that count
 * is loading or failed, and then no number is shown.
 */
export function ScoreHistogram({ d, flaggedCount }: { d: ScoreDistribution; flaggedCount: number | null }) {
  const [hover, setHover] = useState<number | null>(null);
  const max = Math.max(1, ...d.bins.map((b) => b.count));
  const t = d.threshold;
  const lo = d.bins[0]?.from ?? 0;
  const hi = d.bins.at(-1)?.to ?? 1;
  const tPct = t == null ? null : thresholdPosition(d.bins, t);
  const sides = d.bins.map((b, i) => (t == null ? null : binSide(b, t, i === d.bins.length - 1)));
  const hasContains = sides.includes("contains");
  const total = d.bins.reduce((n, b) => n + b.count, 0);
  const fill = (side: BinSide | null) => (side === "above" ? ABOVE : side === "contains" ? CONTAINS : BELOW);
  return (
    <div>
      <p className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-[12.5px] text-ink-2">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-[3px]" style={{ background: BELOW }} aria-hidden /> Below the threshold
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-[3px]" style={{ background: ABOVE }} aria-hidden /> At or above
        </span>
        {hasContains ? (
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2.5 rounded-[3px]" style={{ background: CONTAINS }} aria-hidden /> Contains the threshold
          </span>
        ) : null}
        {t != null && flaggedCount != null ? (
          <span className="text-ink-3">
            {formatInt(flaggedCount)} of {formatInt(total)} flows at or above {t.toFixed(3)}
          </span>
        ) : null}
      </p>
      <div className="relative h-48" aria-hidden>
        <div className="absolute inset-0 flex items-end gap-[2px] border-b border-line-strong">
          {d.bins.map((b, i) => (
            <div key={b.from} className="relative flex h-full min-w-0 flex-1 items-end" onPointerEnter={() => setHover(i)} onPointerLeave={() => setHover(null)}>
              <div
                className="w-full rounded-t-[4px]"
                style={{ height: b.count ? `max(2px, ${(b.count / max) * 100}%)` : 0, background: fill(sides[i]), opacity: hover != null && hover !== i ? 0.5 : 1 }}
              />
              {hover === i ? (
                <div className={cn("absolute bottom-full z-20 mb-2", i > d.bins.length / 2 ? "right-0" : "left-0")}>
                  <TooltipCard
                    title={`Score ${b.from.toFixed(2)}–${b.to.toFixed(2)}`}
                    rows={[
                      { label: "Flows", value: formatInt(b.count) },
                      { label: "Share", value: formatPercent(total ? b.count / total : 0) },
                      ...(sides[i] ? [{ label: "Side", value: SIDE_LABEL[sides[i]] }] : []),
                    ]}
                  />
                </div>
              ) : null}
            </div>
          ))}
        </div>
        {tPct != null ? (
          <div className="pointer-events-none absolute inset-y-0 border-l-2 border-dashed border-ink" style={{ left: `${tPct}%` }}>
            <span className={cn("absolute -top-1 rounded-sm bg-overlay px-1.5 py-0.5 font-mono text-[11px] whitespace-nowrap text-ink", tPct > 75 ? "right-1.5" : "left-1.5")}>
              threshold {t?.toFixed(3)}
            </span>
          </div>
        ) : null}
      </div>
      <div className="mt-1.5 flex justify-between font-mono text-[11px] text-ink-3" aria-hidden>
        <span>{lo.toFixed(2)}</span>
        <span>anomaly score</span>
        <span>{hi.toFixed(2)}</span>
      </div>
    </div>
  );
}

export function ScoreTable({ d }: { d: ScoreDistribution }) {
  const t = d.threshold;
  return (
    <DataTable
      caption="Flows by anomaly score"
      columns={[
        { key: "b", label: "Score" },
        { key: "c", label: "Flows", align: "right" },
        { key: "s", label: "Side of threshold" },
      ]}
      rows={d.bins.map((b, i) => ({
        b: <span className="font-mono">{`${b.from.toFixed(2)}–${b.to.toFixed(2)}`}</span>,
        c: <span className="font-mono tabular-nums">{formatInt(b.count)}</span>,
        s: t == null ? "–" : SIDE_LABEL[binSide(b, t, i === d.bins.length - 1)],
      }))}
    />
  );
}

export function topShares(features: Anomaly["features"], n = 3) {
  return [...(features ?? [])].sort((a, b) => b.contribution - a.contribution).slice(0, n);
}

export function AnomalyTable({ items }: { items: Anomaly[] }) {
  return (
    <ScrollRegion label="Flows scored above the threshold, scrolls sideways" className="overflow-x-auto">
      <DataTable
        caption="Flows scored above the threshold"
        columns={[
          { key: "o", label: "Origin · time" },
          { key: "f", label: "Flow" },
          { key: "s", label: "Score", align: "right" },
          { key: "x", label: "Furthest from normal on" },
          { key: "a", label: "Alert" },
        ]}
        rows={items.map((a) => ({
          o: (
            <span className="inline-flex items-center gap-2 whitespace-nowrap">
              <OriginStamp origin={a.flow.origin} size="xs" />
              <span className="font-mono text-[12.5px] text-ink-2" title={formatDateTime(a.flow.ts)}>
                {formatClock(a.flow.ts)}
              </span>
            </span>
          ),
          f: (
            <span className="font-mono text-[12.5px] whitespace-nowrap">
              {a.flow.src_ip} → {formatEndpoint(a.flow.dst_ip, a.flow.dst_port)} <span className="text-ink-3">{a.flow.protocol}</span>
            </span>
          ),
          s: (
            <span className="font-mono tabular-nums whitespace-nowrap">
              {a.score.toFixed(3)} <span className="text-ink-3">/ {a.threshold.toFixed(3)}</span>
            </span>
          ),
          x: (
            <span className="text-[12.5px] text-ink-2">
              {topShares(a.features)
                .map((f) => `${f.name} ${formatPercent(f.contribution, 0)}`)
                .join(", ") || "–"}
            </span>
          ),
          a: a.alert_id ? (
            <Link href={`/alerts/${a.alert_id}`} className="text-cyan hover:underline">
              Open
            </Link>
          ) : (
            <span className="text-ink-3">none</span>
          ),
        }))}
      />
    </ScrollRegion>
  );
}
