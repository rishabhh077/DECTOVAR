"use client";

import { Pause, Play, ShieldCheck } from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { AlertFeed } from "@/components/live/alert-feed";
import { Pulse, type Sample } from "@/components/live/pulse";
import { RunConsole } from "@/components/live/run-console";
import { FlowTable } from "@/components/network/flow-table";
import { Page, PageHeader } from "@/components/shell/page";
import { Button } from "@/components/ui/button";
import { OriginBand } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type {
  Alert,
  Flow,
  Run,
  WsFlowsData,
  WsStatsData,
} from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { formatInt } from "@/lib/format";
import { isGap } from "@/lib/live/feed";
import { useLiveFeed } from "@/lib/live/use-live-feed";
import { useSession } from "@/lib/session";
import { useLive, useLiveMessage } from "@/lib/ws/provider";

const ALERT_CAP = 50;
const FLOW_CAP = 120;
const SAMPLE_CAP = 60;

export function LiveScreen() {
  const { user } = useSession();
  const { state, epoch } = useLive();
  const alerts = useLiveFeed<Alert>(ALERT_CAP, (a) => a.id);
  const flows = useLiveFeed<Flow>(FLOW_CAP, (f) => f.id);
  const [stats, setStats] = useState<WsStatsData | null>(null);
  const [samples, setSamples] = useState<Sample[]>([]);
  const [dropped, setDropped] = useState(0);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const [runPatch, setRunPatch] = useState<Record<string, Run>>({});

  // History: the newest alerts of the last hour, refetched on every resync.
  const history = useResource("alerts", (s) =>
    endpoints.alerts(
      { window: "1h", limit: ALERT_CAP, sort: "created_at", order: "desc" },
      s,
    ),
  );
  // Until the first `stats` message, the pulse reads 15-minute averages over REST.
  const seedOverview = useResource("pulse-overview", (s) =>
    endpoints.overview({ window: "15m" }, s),
  );
  const seedNet = useResource("pulse-net", (s) =>
    endpoints.networkStats({ window: "15m" }, s),
  );
  const seeded = useMemo<WsStatsData | null>(() => {
    const o = seedOverview.data;
    if (!o) return null;
    return {
      events_per_second: o.events_per_second,
      bytes_per_second: seedNet.data ? seedNet.data.bytes / 900 : 0,
      open_alerts: o.open_alerts,
      open_incidents: o.open_incidents,
      origins: o.origins,
    };
  }, [seedOverview.data, seedNet.data]);
  const scenarios = useResource("scenarios", (s) => endpoints.scenarios(s));
  const runs = useResource("runs", (s) => endpoints.runs(s), {
    intervalMs: 30_000,
  });

  const { seed, gap } = alerts;
  useEffect(() => {
    if (history.data) seed(history.data.items);
  }, [history.data, seed]);

  // Mark the break in both lists when the socket comes back after a resync.
  const firstEpoch = useRef(epoch);
  useEffect(() => {
    if (epoch === firstEpoch.current) return;
    gap();
    flows.gap();
  }, [epoch, gap, flows.gap]); // eslint-disable-line react-hooks/exhaustive-deps

  const flash = useCallback((id: string) => {
    setFresh((s) => new Set(s).add(id));
    window.setTimeout(
      () =>
        setFresh((s) => {
          const n = new Set(s);
          n.delete(id);
          return n;
        }),
      2400,
    );
  }, []);

  useLiveMessage("alert.created", (m) => {
    const a = m.data as Alert;
    alerts.push([a]);
    flash(a.id);
  });
  useLiveMessage("alert.updated", (m) => alerts.push([m.data as Alert]));
  useLiveMessage("flows", (m) => {
    const d = m.data as WsFlowsData;
    flows.push(d.flows);
    if (d.dropped) setDropped((n) => n + d.dropped);
  });
  useLiveMessage("stats", (m) => {
    const d = m.data as WsStatsData;
    setStats(d);
    setSamples((s) => [
      ...s.slice(-(SAMPLE_CAP - 1)),
      { t: Date.parse(m.ts) || Date.now(), eps: d.events_per_second },
    ]);
  });
  useLiveMessage("run.updated", (m) => {
    const r = m.data as Run;
    setRunPatch((p) => ({ ...p, [r.id]: r }));
    if (r.status !== "running") runs.reload();
  });

  const runList = useMemo(() => {
    const base = runs.data?.items ?? [];
    const merged = base.map((r) => runPatch[r.id] ?? r);
    for (const r of Object.values(runPatch))
      if (!merged.some((x) => x.id === r.id)) merged.unshift(r);
    return merged.sort((a, b) => b.started_at.localeCompare(a.started_at));
  }, [runs.data, runPatch]);

  const paused = alerts.paused;
  const setPaused = (p: boolean) => {
    alerts.setPaused(p);
    flows.setPaused(p);
  };
  const waiting = alerts.waiting + flows.waiting;
  const alertRows = alerts.rows;
  const flowRows = flows.rows.filter((r): r is Flow => !isGap(r));
  const offline = state === "offline" || state === "refused";

  return (
    <Page>
      <PageHeader
        title="Live Threat Monitor"
        description="Alerts and flows as the pipeline produces them. The socket says when something changed; every list is backed by the REST API."
        actions={
          <Button
            variant={paused ? "primary" : "secondary"}
            icon={
              paused ? (
                <Play className="size-4" />
              ) : (
                <Pause className="size-4" />
              )
            }
            aria-pressed={paused}
            onClick={() => setPaused(!paused)}
          >
            {paused ? "Resume live feed" : "Pause live feed"}
          </Button>
        }
      >
        <OriginBand counts={(stats ?? seeded)?.origins} />
        {paused ? (
          <p
            role="status"
            className="rounded-md border border-line-strong bg-raised px-3 py-2 text-[13px] text-ink-2"
          >
            Paused.{" "}
            {waiting
              ? `${formatInt(waiting)} new items are waiting`
              : "New items will wait here"}
            {alerts.missed + flows.missed
              ? `, and ${formatInt(alerts.missed + flows.missed)} older ones were dropped; they are still in the API`
              : ""}
            . Resume to show them.
          </p>
        ) : null}
        {offline ? (
          <p
            role="status"
            className="rounded-md border border-sev-high/40 bg-raised px-3 py-2 text-[13px] text-ink-2"
          >
            {state === "refused"
              ? "The API refused the live connection from this address. Lists below are from the last REST fetch and won't update by themselves."
              : "The live connection is down and retrying. Lists below are from the last REST fetch."}
          </p>
        ) : null}
      </PageHeader>

      <div className="space-y-5">
        <Panel>
          <Pulse
            stats={stats ?? seeded}
            samples={samples}
            source={stats ? "live" : "rest"}
            throughputKnown={Boolean(stats || seedNet.data)}
          />
        </Panel>

        <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
          <div className="min-w-0 space-y-5">
            <Panel aria-labelledby="alerts-title">
              <PanelHeader
                id="alerts-title"
                title="Alerts"
                description={`Newest first, the last ${ALERT_CAP}. Select one to investigate it.`}
              />
              <PanelBody>
                {history.status === "error" && alertRows.length === 0 ? (
                  <ErrorState error={history.error} onRetry={history.reload} />
                ) : history.status === "loading" && alertRows.length === 0 ? (
                  <SkeletonRows rows={6} />
                ) : alertRows.length === 0 ? (
                  <EmptyState
                    icon={ShieldCheck}
                    title="No alerts in the last hour"
                  >
                    New detections appear here the moment the engine raises
                    them. Start an attack scenario to watch one arrive.
                  </EmptyState>
                ) : (
                  <AlertFeed rows={alertRows} fresh={fresh} />
                )}
              </PanelBody>
            </Panel>

            <Panel aria-labelledby="stream-title">
              <PanelHeader
                id="stream-title"
                title="Flow stream"
                description={`Flows pushed over the socket since you opened this page, newest first, the last ${FLOW_CAP}.`}
                meta={
                  dropped ? (
                    <span
                      className="font-mono text-[11.5px] text-ink-3"
                      title="The server sends at most 25 flows per message and 4 messages per second. The rest are stored but not streamed."
                    >
                      {formatInt(dropped)} not streamed
                    </span>
                  ) : null
                }
              />
              <PanelBody>
                {flowRows.length === 0 ? (
                  <p className="text-[13px] text-ink-3">
                    {state === "open"
                      ? "Waiting for traffic. Flows stream in while a sensor or run is sending."
                      : "Connecting to the live feed…"}
                  </p>
                ) : (
                  <div className="max-h-[480px] overflow-y-auto">
                    <FlowTable
                      flows={flowRows}
                      caption="Streamed flows, newest first"
                    />
                  </div>
                )}
              </PanelBody>
            </Panel>
          </div>
          <RunConsole
            scenarios={scenarios}
            runs={runs.data ? runList : undefined}
            user={user}
            onChanged={runs.reload}
          />
        </div>
      </div>
    </Page>
  );
}
