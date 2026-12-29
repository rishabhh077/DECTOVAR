"use client";

import { FlaskConical } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/charts/chart-frame";
import type { DetectionLimitRow, DetectionLimits, Evaluation, Throughput } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatDateTime, formatInt, formatPercent } from "@/lib/format";
import { ScrollRegion } from "@/components/ui/scroll-region";

/** "Synthetic traffic" travels with every figure measured on ARMIN's generator (DECISIONS #13). */
export function SyntheticStamp({ className }: { className?: string }) {
  return (
    <span className={cn("inline-flex h-6 items-center gap-1.5 rounded-sm border border-[oklch(0.8_0.09_305/0.45)] bg-origin-dim px-2 text-xs font-semibold text-origin", className)}>
      <FlaskConical className="size-3.5" aria-hidden />
      Synthetic traffic
    </span>
  );
}

function Metric({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="rounded-md border border-line bg-sunken px-3.5 py-3">
      <dt className="text-[12.5px] text-ink-3">{label}</dt>
      <dd className="mt-1 font-mono text-[22px] leading-7 text-ink tabular-nums">{value}</dd>
      <dd className="mt-1 text-[12px] leading-4 text-ink-3">{hint}</dd>
    </div>
  );
}

function Sub({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <section className={className}>
      <h3 className="mb-2 text-[13px] font-medium text-ink-2">{title}</h3>
      {children}
    </section>
  );
}

/** A dataset name as people read it: "armin-synthetic-seed202" stays as is, in mono, with its split. */
export function EvaluationFacts({ ev }: { ev: Evaluation }) {
  return (
    <p className="text-[13px] leading-6 text-ink-2">
      Dataset <span className="font-mono text-ink">{ev.dataset}</span>, {ev.split === "heldout" ? "held-out" : ev.split} split: {formatInt(ev.rows)} labelled units, {formatInt(ev.positives)} of
      them attacks. Evaluated {formatDateTime(ev.evaluated_at, { seconds: false })}.
    </p>
  );
}

export function EvaluationBody({ ev }: { ev: Evaluation }) {
  const c = ev.confusion;
  return (
    <div className="space-y-5">
      <EvaluationFacts ev={ev} />
      <dl className="grid grid-cols-2 gap-2.5 md:grid-cols-5">
        <Metric label="Precision" value={formatPercent(ev.precision)} hint="Alerts that were a real attack" />
        <Metric label="Recall" value={formatPercent(ev.recall)} hint="Attacks that raised the right alert" />
        <Metric label="F1" value={ev.f1.toFixed(3)} hint="Balance of the two" />
        <Metric label="False positive rate" value={formatPercent(ev.false_positive_rate)} hint="Benign units that raised an alert" />
        <Metric label="False negative rate" value={formatPercent(ev.false_negative_rate)} hint="Attacks missed" />
      </dl>
      {ev.roc_auc != null ? <p className="text-[12.5px] text-ink-3">ROC AUC {ev.roc_auc.toFixed(3)}</p> : null}

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,280px)_minmax(0,1fr)]">
        <Sub title="Confusion">
          <table className="w-full border-collapse text-[13px]">
            <caption className="sr-only">Confusion counts</caption>
            <thead>
              <tr className="text-[12px] text-ink-3">
                <td />
                <th scope="col" className="pb-1.5 text-right font-medium">Alert</th>
                <th scope="col" className="pb-1.5 text-right font-medium">No alert</th>
              </tr>
            </thead>
            <tbody className="font-mono tabular-nums">
              <tr className="border-t border-line">
                <th scope="row" className="py-2 text-left font-sans font-normal text-ink-2">Attack</th>
                <td className="py-2 text-right text-ink">{formatInt(c.tp)} <span className="font-sans text-[11.5px] text-ink-3">TP</span></td>
                <td className="py-2 text-right text-ink">{formatInt(c.fn)} <span className="font-sans text-[11.5px] text-ink-3">FN</span></td>
              </tr>
              <tr className="border-t border-line">
                <th scope="row" className="py-2 text-left font-sans font-normal text-ink-2">Benign</th>
                <td className="py-2 text-right text-ink">{formatInt(c.fp)} <span className="font-sans text-[11.5px] text-ink-3">FP</span></td>
                <td className="py-2 text-right text-ink">{formatInt(c.tn)} <span className="font-sans text-[11.5px] text-ink-3">TN</span></td>
              </tr>
            </tbody>
          </table>
          <p className="mt-2 text-[12px] leading-5 text-ink-3">
            FP also counts wrong-rule and unattributable alerts, so it can exceed the benign units that alerted; precision uses it.
          </p>
        </Sub>
        {ev.per_rule?.length ? (
          <Sub title="By rule">
            <ScrollRegion label="Results by rule, scrolls sideways" className="overflow-x-auto">
              <DataTable
                caption="Results by rule"
                columns={[
                  { key: "r", label: "Rule" },
                  { key: "tp", label: "Detected", align: "right" },
                  { key: "fn", label: "Missed", align: "right" },
                  { key: "fp", label: "False positives", align: "right" },
                ]}
                rows={ev.per_rule.map((r) => ({
                  r: <span className="font-mono text-[12.5px]">{r.rule_id}</span>,
                  tp: <span className="font-mono tabular-nums">{formatInt(r.tp)}</span>,
                  fn: <span className="font-mono tabular-nums">{formatInt(r.fn)}</span>,
                  fp: <span className={cn("font-mono tabular-nums", r.fp > 0 && "text-sev-medium")}>{formatInt(r.fp)}</span>,
                }))}
              />
            </ScrollRegion>
          </Sub>
        ) : null}
      </div>

      {ev.per_category.length ? (
        <Sub title="Recall by attack kind">
          <ul className="grid grid-cols-1 gap-x-6 gap-y-1 text-[13px] sm:grid-cols-2 lg:grid-cols-3">
            {ev.per_category.map((k) => (
              <li key={k.category} className="flex items-baseline justify-between gap-3 border-b border-line py-1.5">
                <span className="min-w-0 truncate font-mono text-[12.5px] text-ink-2">{k.category}</span>
                <span className="shrink-0 font-mono text-ink tabular-nums">
                  {formatPercent(k.recall)} <span className="text-ink-3">of {formatInt(k.rows)}</span>
                </span>
              </li>
            ))}
          </ul>
        </Sub>
      ) : null}

      {ev.latency_ms ? (
        <Sub title="Time to alert during replay">
          <p className="text-[13px] leading-6 text-ink-2">
            Median <span className="font-mono text-ink">{ev.latency_ms.p50} ms</span>, 95th percentile <span className="font-mono text-ink">{ev.latency_ms.p95} ms</span>, over{" "}
            {formatInt(ev.latency_ms.n)} matched alerts. Measured from the client sending a batch to receiving the alert, during a flat-out replay; it is not the
            latency of a steady live feed (see the limitations).
          </p>
        </Sub>
      ) : null}

      <Limitations items={ev.limitations} />
    </div>
  );
}

export function Limitations({ items }: { items: string[] }) {
  if (!items.length) return null;
  return (
    <Sub title="Limitations, as the evaluation states them">
      <ol className="list-decimal space-y-1.5 pl-5 text-[13px] leading-6 text-ink-2 marker:text-ink-3">
        {items.map((l) => (
          <li key={l}>{l}</li>
        ))}
      </ol>
    </Sub>
  );
}

export function ThroughputBody({ t }: { t: Throughput }) {
  return (
    <div className="space-y-3">
      <dl className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
        <Metric label="Flows per second" value={formatInt(Math.round(t.events_per_second))} hint="Accepted by /ingest, in batches of 1,000" />
        <Metric label="Median time to alert" value={`${t.p50_latency_ms} ms`} hint="Port scan sent to alert received, under that load" />
        <Metric label="95th percentile" value={`${t.p95_latency_ms} ms`} hint="Same trials" />
      </dl>
      <p className="text-[12.5px] leading-5 text-ink-3">
        Measured by a client against a running API on {t.hardware}, {formatDateTime(t.measured_at, { seconds: false })}. The time to alert includes queueing behind the
        background load.
      </p>
    </div>
  );
}

// --- Detection limits (A11). Rendered from /analytics/evaluation when the API serves it. ---

export type LimitRow = DetectionLimitRow;

/** Group the sweep by attack, keeping the sweep's own step order. */
export function limitSweeps(rows: LimitRow[]) {
  const by = new Map<string, { attack: string; rule: string; unit: string; steps: LimitRow[]; others: Set<string> }>();
  for (const r of rows) {
    const k = `${r.attack}|${r.rule}|${r.unit}`;
    let g = by.get(k);
    if (!g) by.set(k, (g = { attack: r.attack, rule: r.rule, unit: r.unit, steps: [], others: new Set() }));
    g.steps.push(r);
    for (const o of r.other_rules_on_misses) g.others.add(o);
  }
  return [...by.values()].map((g) => ({ ...g, others: [...g.others], edge: detectionEdge(g.steps) }));
}

/**
 * Where reliable detection starts. Most sweeps get easier as the value rises (more ports, more guesses):
 * "from" the smallest fully detected value above every miss. Some get harder (spread over more hours):
 * "up to" the largest fully detected value below every miss. Anything else is reported as mixed.
 */
export function detectionEdge(steps: Pick<LimitRow, "value" | "recall">[]): { kind: "from" | "up_to" | "always" | "never" | "mixed"; value: number | null } {
  const hits = steps.filter((s) => s.recall >= 1).map((s) => s.value);
  const misses = steps.filter((s) => s.recall < 1).map((s) => s.value);
  if (!hits.length) return { kind: "never", value: null };
  if (!misses.length) return { kind: "always", value: Math.min(...hits) };
  if (Math.max(...misses) < Math.min(...hits)) return { kind: "from", value: Math.min(...hits) };
  if (Math.min(...misses) > Math.max(...hits)) return { kind: "up_to", value: Math.max(...hits) };
  return { kind: "mixed", value: null };
}

function EdgeText({ e }: { e: ReturnType<typeof detectionEdge> }) {
  if (e.kind === "from") return <>from {e.value}</>;
  if (e.kind === "up_to") return <>up to {e.value}</>;
  if (e.kind === "always") return <>at every step tested</>;
  if (e.kind === "never") return <span className="text-sev-medium">not at any step</span>;
  return <>not monotone</>;
}

function StepMark({ recall }: { recall: number }) {
  // Shape carries the reading, not colour: full, partial, none.
  if (recall >= 1) return <span className="inline-block size-2.5 rounded-full bg-emerald" aria-hidden />;
  if (recall > 0) return <span className="inline-block size-2.5 rounded-full border-2 border-sev-medium bg-[linear-gradient(90deg,var(--dv-sev-medium)_50%,transparent_50%)]" aria-hidden />;
  return <span className="inline-block size-2.5 rounded-full border-2 border-ink-3" aria-hidden />;
}

export function DetectionLimitsView({ limits }: { limits: DetectionLimits }) {
  const sweeps = limitSweeps(limits.rows);
  const [all, setAll] = useState(false);
  return (
    <div className="space-y-3">
      <p className="text-[13px] leading-6 text-ink-2">
        Each step is {limits.seeds.length} trials of one attack, with no background traffic. {limits.note} Generated {formatDateTime(limits.generated_at, { seconds: false })}.
      </p>
      <p className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-ink-3" aria-hidden>
        <span className="inline-flex items-center gap-1.5"><StepMark recall={1} /> every trial detected</span>
        <span className="inline-flex items-center gap-1.5"><StepMark recall={0.5} /> some</span>
        <span className="inline-flex items-center gap-1.5"><StepMark recall={0} /> none</span>
      </p>
      <ScrollRegion label="Recall at each step of attack intensity, scrolls sideways" className="overflow-x-auto">
        <table className="w-full min-w-[640px] border-collapse text-[13px]">
          <caption className="sr-only">Recall at each step of attack intensity</caption>
          <thead>
            <tr className="text-left text-[12px] text-ink-3">
              <th scope="col" className="pb-2 font-medium">Attack</th>
              <th scope="col" className="pb-2 font-medium">Varied</th>
              <th scope="col" className="pb-2 font-medium">Recall at each step</th>
              <th scope="col" className="pb-2 text-right font-medium">Always detected</th>
            </tr>
          </thead>
          <tbody>
            {sweeps.map((g) => (
              <tr key={`${g.attack}|${g.unit}`} className="border-t border-line align-top">
                <th scope="row" className="py-2 pr-3 text-left font-normal">
                  <span className="text-ink">{g.attack}</span>
                  <span className="block font-mono text-[11.5px] text-ink-3">{g.rule}</span>
                </th>
                <td className="py-2 pr-3 text-ink-2">{g.unit}</td>
                <td className="py-2 pr-3">
                  <ul className="flex flex-wrap gap-1.5">
                    {g.steps.map((s) => (
                      <li key={s.value} className="inline-flex items-center gap-1 rounded-sm bg-sunken px-1.5 py-0.5 font-mono text-[11.5px] text-ink-2 tabular-nums" title={`${s.value} ${g.unit}: ${s.detected} of ${s.trials} detected`}>
                        <StepMark recall={s.recall} />
                        {s.value}
                        <span className="sr-only">: {s.detected} of {s.trials} detected</span>
                      </li>
                    ))}
                  </ul>
                  {g.others.length ? <span className="mt-1 block text-[12px] text-ink-3">Misses raised {g.others.join(", ")} instead</span> : null}
                </td>
                <td className="py-2 text-right font-mono whitespace-nowrap text-ink tabular-nums">
                  <EdgeText e={g.edge} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </ScrollRegion>
      <p className="text-[12px] leading-5 text-ink-3">These describe the default thresholds on synthetic traffic. They are not a target to tune towards.</p>
      <Button size="sm" variant="quiet" aria-expanded={all} onClick={() => setAll((v) => !v)}>
        {all ? "Hide every row" : `Show every row (${formatInt(limits.rows.length)})`}
      </Button>
      {all ? (
        <ScrollRegion label="Every step of the detection-limits sweep, scrolls" className="max-h-[420px] overflow-auto">
          <DataTable
            caption="Every step of the detection-limits sweep"
            columns={[
              { key: "a", label: "Attack" },
              { key: "u", label: "Varied" },
              { key: "v", label: "Step", align: "right" },
              { key: "d", label: "Detected", align: "right" },
              { key: "r", label: "Recall", align: "right" },
            ]}
            rows={limits.rows.map((r) => ({
              a: r.attack,
              u: r.unit,
              v: <span className="font-mono tabular-nums">{r.value}</span>,
              d: <span className="font-mono tabular-nums">{r.detected} of {r.trials}</span>,
              r: <span className="font-mono tabular-nums">{formatPercent(r.recall, 0)}</span>,
            }))}
          />
        </ScrollRegion>
      ) : null}
    </div>
  );
}
