"use client";

import { ScanSearch } from "lucide-react";
import { DetectionLimitsView, EvaluationBody, SyntheticStamp, ThroughputBody } from "@/components/analysis/evaluation";
import { AnomalyTable, FeatureList, ModelState, ScoreHistogram, ScoreTable } from "@/components/analysis/model";
import { ChartFrame } from "@/components/charts/chart-frame";
import { Page, PageHeader } from "@/components/shell/page";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import { useResource } from "@/lib/api/use-resource";
import { WINDOW_LABEL } from "@/lib/domain";
import { OriginControl, WindowControl, originParam, useOriginFilter, useWindowFilter } from "./filters";

export function AnalysisScreen() {
  const [win, setWin] = useWindowFilter("24h");
  const [origin, setOrigin] = useOriginFilter();
  const model = useResource("model", (s) => endpoints.model(s), { intervalMs: 60_000 });
  const ready = model.data?.status === "ready";
  const q = { window: win, origin: originParam(origin) };
  const dist = useResource(ready ? `dist:${win}:${origin}` : null, (s) => endpoints.scoreDistribution(q, s));
  // The chart and the list share `q`, so the list's total is the flagged count for exactly the chart's selection (D41).
  const anomalies = useResource(ready ? `anom:${win}:${origin}` : null, (s) => endpoints.anomalies({ ...q, limit: 50 }, s));
  const evaluation = useResource("evaluation", (s) => endpoints.evaluation(s));

  const ev = evaluation.data;
  const limits = ev?.detection_limits ?? null;

  return (
    <Page>
      <PageHeader
        title="AI Analysis"
        description="PHANTOM, an Isolation Forest trained on normal traffic, scores how unlike it each flow is. It is a statistical model, not a chatbot: it gives a score, not an explanation."
      />

      <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,1fr)]">
        <Panel aria-labelledby="model-title">
          <PanelHeader id="model-title" title="Model" description={model.data ? `${model.data.name}, version ${model.data.version}, as the API reports it.` : undefined} />
          <PanelBody>
            {model.status === "loading" ? (
              <SkeletonRows rows={4} />
            ) : model.status === "error" && !model.data ? (
              <ErrorState error={model.error} onRetry={model.reload} />
            ) : model.data ? (
              <ModelState m={model.data} />
            ) : null}
          </PanelBody>
        </Panel>
        <Panel aria-labelledby="features-title">
          <PanelHeader
            id="features-title"
            title="What it looks at"
            meta={model.data ? <span className="text-[12.5px] text-ink-3">{model.data.features.length}</span> : null}
            description="The flow features the model is built on. On an alert, each one's share of the distance from normal traffic is a reading aid, not the model's own reasoning."
          />
          <PanelBody>{model.data ? <FeatureList features={model.data.features} /> : <SkeletonRows rows={4} />}</PanelBody>
        </Panel>
      </div>

      {ready ? (
        <div className="mt-5 grid grid-cols-1 gap-5">
          <ChartFrame
            id="dist-title"
            title="Score distribution"
            description={`Flows of the last ${WINDOW_LABEL[win]} by anomaly score. Flows at or above the threshold are flagged.`}
            actions={
              <>
                <WindowControl value={win} onChange={setWin} />
                <OriginControl value={origin} onChange={setOrigin} />
              </>
            }
            chart={
              dist.status === "loading" ? (
                <SkeletonRows rows={4} />
              ) : dist.status === "error" && !dist.data ? (
                <ErrorState error={dist.error} onRetry={dist.reload} />
              ) : dist.data && dist.data.bins.some((b) => b.count > 0) ? (
                <ScoreHistogram d={dist.data} flaggedCount={anomalies.status === "ok" ? anomalies.data.total : null} />
              ) : (
                <EmptyState icon={ScanSearch} title="No flow was scored in this window" />
              )
            }
            table={dist.data ? <ScoreTable d={dist.data} /> : null}
          />
          <Panel aria-labelledby="anom-title">
            <PanelHeader id="anom-title" title="Anomalous flows" description="Flows scored at or above the threshold, highest score first." />
            <PanelBody>
              {anomalies.status === "loading" ? (
                <SkeletonRows rows={4} />
              ) : anomalies.status === "error" && !anomalies.data ? (
                <ErrorState error={anomalies.error} onRetry={anomalies.reload} />
              ) : anomalies.data?.items.length ? (
                <AnomalyTable items={anomalies.data.items} />
              ) : (
                <EmptyState icon={ScanSearch} title="No flow crossed the threshold in this window" />
              )}
            </PanelBody>
          </Panel>
        </div>
      ) : null}

      <section aria-labelledby="eval-heading" className="mt-8">
        <div className="mb-3 flex flex-wrap items-center gap-3">
          <h2 id="eval-heading" className="text-[18px] font-semibold tracking-[-0.01em] text-ink">
            How detection has been measured
          </h2>
          <SyntheticStamp />
        </div>
        <p className="mb-4 max-w-[80ch] text-[13.5px] leading-6 text-ink-2">
          Every figure here is read from a file the evaluation script wrote. All of it was measured on synthetic traffic from DECTOVAR&apos;s own test generator, never on a
          real network, so it shows the rules behave consistently, not how they would fare against an unknown attacker.
        </p>

        {evaluation.status === "loading" ? (
          <Panel className="p-5">
            <SkeletonRows rows={6} />
          </Panel>
        ) : evaluation.status === "error" && !ev ? (
          <ErrorState error={evaluation.error} onRetry={evaluation.reload} />
        ) : ev ? (
          <div className="space-y-5">
            <Panel aria-labelledby="rules-eval-title">
              <PanelHeader id="rules-eval-title" title="Rule detection" description="The default rules, scored per labelled attack episode." actions={<SyntheticStamp />} />
              <PanelBody>
                {ev.rules ? <EvaluationBody ev={ev.rules} /> : <p className="text-[13px] text-ink-3">The rules have not been evaluated yet.</p>}
              </PanelBody>
            </Panel>

            <Panel aria-labelledby="limits-title">
              <PanelHeader
                id="limits-title"
                title="Detection limits"
                description="Where each rule stops detecting as an attack gets slower, smaller or more spread out, at the default thresholds on synthetic traffic."
                actions={<SyntheticStamp />}
              />
              <PanelBody>
                {limits ? (
                  <DetectionLimitsView limits={limits} />
                ) : (
                  <p className="text-[13px] leading-6 text-ink-3">Detection limits are not served by the API yet, so none are shown.</p>
                )}
              </PanelBody>
            </Panel>

            <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-2">
              <Panel aria-labelledby="model-eval-title">
                <PanelHeader id="model-eval-title" title="Model evaluation" />
                <PanelBody>
                  {ev.model ? (
                    <EvaluationBody ev={ev.model} />
                  ) : (
                    <p className="text-[13px] leading-6 text-ink-3">
                      {model.data?.status === "not_trained" ? "None: the model is not trained, so it has not been evaluated." : "The model has not been evaluated yet."}
                    </p>
                  )}
                </PanelBody>
              </Panel>
              <Panel aria-labelledby="tp-title">
                <PanelHeader id="tp-title" title="Throughput and time to alert" description="Synthetic benign flows sent as fast as the API accepts them, with port scans mixed in." actions={<SyntheticStamp />} />
                <PanelBody>{ev.throughput ? <ThroughputBody t={ev.throughput} /> : <p className="text-[13px] text-ink-3">Not measured yet.</p>}</PanelBody>
              </Panel>
            </div>
          </div>
        ) : null}
      </section>
    </Page>
  );
}
