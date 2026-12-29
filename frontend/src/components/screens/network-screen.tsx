"use client";

import { Network, Radio } from "lucide-react";
import { useState } from "react";
import { BarList } from "@/components/charts/bar-list";
import { ChartFrame, DataTable } from "@/components/charts/chart-frame";
import { TrafficChart } from "@/components/charts/traffic-chart";
import { CONN_STATE_MEANING, FlowTable } from "@/components/network/flow-table";
import { TopologyGraph, TopologyTable } from "@/components/network/topology";
import { Page, PageHeader } from "@/components/shell/page";
import { OriginBand } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { Skeleton, SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints, flowOriginCounts } from "@/lib/api/endpoints";
import { useResource } from "@/lib/api/use-resource";
import { WINDOW_LABEL } from "@/lib/domain";
import { formatBytes, formatClock, formatCompact, formatCount, formatInt } from "@/lib/format";
import { OriginControl, WindowControl, originParam, useOriginFilter, useWindowFilter } from "./filters";

const REFRESH_MS = 15_000;

function Stat({ label, value, title }: { label: string; value: string; title?: string }) {
  return (
    <div className="min-w-0 px-5 py-4" title={title}>
      <dt className="text-[12.5px] text-ink-3">{label}</dt>
      <dd className="mt-1 font-display text-[22px] leading-7 font-semibold tracking-[-0.01em] text-ink tabular-nums">{value}</dd>
    </div>
  );
}

export function NetworkScreen() {
  const [win, setWin] = useWindowFilter("1h");
  const [originF, setOriginF] = useOriginFilter();
  const origin = originParam(originF);
  const key = `${win}|${originF}`;

  const stats = useResource(key, (s) => endpoints.networkStats({ window: win, origin }, s), { intervalMs: REFRESH_MS });
  const topo = useResource(key, (s) => endpoints.topology({ window: win, origin }, s), { intervalMs: REFRESH_MS * 2 });
  const flows = useResource(key, (s) => endpoints.flows({ window: win, origin, limit: 25 }, s), { intervalMs: REFRESH_MS });
  const origins = useResource(win, (s) => flowOriginCounts(win, s), { intervalMs: REFRESH_MS });
  const [topoView, setTopoView] = useState<"graph" | "table">("graph");

  const s = stats.data;
  const bandCounts = origin ? (s ? { live: 0, replay: 0, simulation: 0, [origin]: s.flows } : null) : origins.data;
  const empty = stats.status === "ok" && s && s.flows === 0;

  return (
    <Page>
      <PageHeader
        title="Network Activity"
        description={`Flows observed by GHOST in the last ${WINDOW_LABEL[win]}, from sensors and from simulation or replay runs.`}
        actions={
          <>
            <WindowControl value={win} onChange={setWin} />
            <OriginControl value={originF} onChange={setOriginF} />
          </>
        }
      >
        <OriginBand counts={bandCounts} />
      </PageHeader>

      {stats.status === "error" && !s ? (
        <ErrorState error={stats.error} onRetry={stats.reload} />
      ) : (
        <div className="space-y-5">
          <Panel>
            {s ? (
              <dl className="grid grid-cols-2 divide-line sm:grid-cols-3 lg:grid-cols-5 lg:divide-x">
                <Stat label="Flows" value={formatInt(s.flows)} />
                <Stat label="Bytes" value={formatBytes(s.bytes)} />
                <Stat label="Packets" value={formatCompact(s.packets)} title={formatInt(s.packets)} />
                <Stat label="Unique sources" value={formatInt(s.unique_sources)} />
                <Stat label="Unique destinations" value={formatInt(s.unique_destinations)} />
              </dl>
            ) : (
              <div className="grid grid-cols-2 gap-4 p-5 lg:grid-cols-5">
                {Array.from({ length: 5 }, (_, i) => (
                  <Skeleton key={i} className="h-12" />
                ))}
              </div>
            )}
          </Panel>

          {empty ? (
            <EmptyState icon={Radio} title={`No flows in the last ${WINDOW_LABEL[win]}${origin ? ` from ${origin}` : ""}`}>
              Connect a sensor (System Settings → Sensors) or start a scenario from the Live Threat Monitor. Flows appear here as
              GHOST ingests them. Try a longer window if traffic arrived earlier.
            </EmptyState>
          ) : null}

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
            <ChartFrame
              id="traffic-title"
              className="xl:col-span-2"
              title="Traffic"
              description="Bytes per interval. Sent is source to destination."
              chart={s ? <TrafficChart series={s.series} window={win} /> : <Skeleton className="h-[240px]" />}
              table={
                s ? (
                  <DataTable
                    caption="Traffic per interval"
                    columns={[
                      { key: "ts", label: "Interval (UTC)" },
                      { key: "flows", label: "Flows", align: "right" },
                      { key: "out", label: "Sent", align: "right" },
                      { key: "in", label: "Received", align: "right" },
                    ]}
                    rows={s.series.map((p) => ({ ts: formatClock(p.ts), flows: formatInt(p.flows), out: formatBytes(p.bytes_out), in: formatBytes(p.bytes_in) }))}
                  />
                ) : null
              }
            />
            <Panel>
              <PanelHeader title="Protocols" description="Share of flows" />
              <PanelBody>
                {s ? (
                  <BarList
                    items={s.protocols.map((p) => ({ key: p.protocol, label: <span className="uppercase">{p.protocol}</span>, value: p.flows, detail: <span className="text-ink-3">{formatBytes(p.bytes)}</span> }))}
                    format={formatInt}
                    empty={<p className="text-[13px] text-ink-3">No flows.</p>}
                  />
                ) : (
                  <SkeletonRows rows={3} />
                )}
                <h3 className="mt-6 mb-3 text-[13px] font-medium text-ink-2">Connection states</h3>
                {s ? (
                  <BarList
                    color="var(--dv-sev-info)"
                    items={s.conn_states.map((c) => ({
                      key: c.state,
                      label: (
                        <span>
                          <span className="font-mono text-ink">{c.state}</span> <span className="text-ink-3">{CONN_STATE_MEANING[c.state]}</span>
                        </span>
                      ),
                      value: c.flows,
                    }))}
                    format={formatInt}
                    empty={<p className="text-[13px] text-ink-3">No flows.</p>}
                  />
                ) : (
                  <SkeletonRows rows={2} />
                )}
              </PanelBody>
            </Panel>
          </div>

          <Panel aria-labelledby="topology-title">
            <PanelHeader
              id="topology-title"
              title="Topology"
              description="Hosts and the links between them, the busiest and riskiest 60. Select a host to trace its links."
              meta={topo.data?.truncated ? <span className="rounded-sm border border-line-strong px-1.5 py-0.5 text-[11.5px] text-ink-3">Showing the top 60 hosts</span> : null}
              actions={
                <Segmented
                  label="Topology view"
                  value={topoView}
                  onChange={setTopoView}
                  options={[
                    { value: "graph", label: "Graph" },
                    { value: "table", label: "Table" },
                  ]}
                />
              }
            />
            <PanelBody>
              {topo.status === "error" && !topo.data ? (
                <ErrorState error={topo.error} onRetry={topo.reload} />
              ) : !topo.data ? (
                <Skeleton className="h-[520px]" />
              ) : topo.data.nodes.length === 0 ? (
                <EmptyState icon={Network} title="No hosts to draw yet">
                  The topology is built from flows in this window. When traffic arrives, internal hosts sit on the inner rings and
                  external addresses on the outer ring.
                </EmptyState>
              ) : topoView === "graph" ? (
                <TopologyGraph topology={topo.data} />
              ) : (
                <TopologyTable topology={topo.data} />
              )}
            </PanelBody>
          </Panel>

          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <Panel>
              <PanelHeader title="Top talkers" description="By bytes" />
              <PanelBody>
                {s ? (
                  <BarList
                    items={s.top_talkers.map((t) => ({
                      key: t.ip,
                      label: <span className="font-mono text-[12.5px] text-ink">{t.ip}</span>,
                      value: t.bytes,
                      detail: (
                        <span className="text-[11.5px] text-ink-3">
                          {t.is_internal ? "internal" : "external"} · {formatCount(t.flows, "flow")}
                        </span>
                      ),
                    }))}
                    format={formatBytes}
                    empty={<p className="text-[13px] text-ink-3">No traffic.</p>}
                  />
                ) : (
                  <SkeletonRows rows={5} />
                )}
              </PanelBody>
            </Panel>
            <Panel>
              <PanelHeader title="Top destination ports" description="By flows" />
              <PanelBody>
                {s ? (
                  <BarList
                    items={s.top_ports.map((p) => ({
                      key: String(p.port),
                      label: (
                        <span>
                          <span className="font-mono text-ink">{p.port}</span>
                          {p.service ? <span className="text-ink-3"> · {p.service}</span> : null}
                        </span>
                      ),
                      value: p.flows,
                    }))}
                    format={formatInt}
                    empty={<p className="text-[13px] text-ink-3">No traffic.</p>}
                  />
                ) : (
                  <SkeletonRows rows={5} />
                )}
              </PanelBody>
            </Panel>
          </div>

          <Panel>
            <PanelHeader
              title="Recent flows"
              description={flows.data ? `Newest ${Math.min(25, flows.data.items.length)} of ${formatInt(flows.data.total)} in this window. Refreshes every 15 s.` : "Newest 25 in this window."}
            />
            <PanelBody>
              {flows.status === "error" && !flows.data ? (
                <ErrorState error={flows.error} onRetry={flows.reload} />
              ) : !flows.data ? (
                <SkeletonRows rows={6} />
              ) : flows.data.items.length === 0 ? (
                <p className="text-[13px] text-ink-3">No flows in this window.</p>
              ) : (
                <FlowTable flows={flows.data.items} caption="Recent flows, newest first" />
              )}
            </PanelBody>
          </Panel>
        </div>
      )}
    </Page>
  );
}
