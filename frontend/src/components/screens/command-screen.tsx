"use client";

import { ArrowDownRight, ArrowUpRight, FolderSearch, Minus, ShieldCheck } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useCallback, useEffect, useMemo, useRef } from "react";
import { ChartFrame, DataTable } from "@/components/charts/chart-frame";
import { SeverityTrend, STACK } from "@/components/charts/severity-trend";
import { Posture } from "@/components/command/posture";
import { AlertFeed } from "@/components/live/alert-feed";
import { Page, PageHeader } from "@/components/shell/page";
import { ButtonLink } from "@/components/ui/button";
import { OriginBand, OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { SeverityBadge, SeverityGlyph } from "@/components/ui/severity";
import { Skeleton, SkeletonRows } from "@/components/ui/skeleton";
import { StatusDot } from "@/components/ui/status";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { Overview } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { cn } from "@/lib/cn";
import { isOrigin, MODULE_INFO, ORIGIN_LABEL, SEVERITIES, SEVERITY_LABEL, WINDOW_LABEL, type Origin } from "@/lib/domain";
import { formatClock, formatDelta, formatDurationS, formatInt, formatRelative } from "@/lib/format";
import { useLiveMessage } from "@/lib/ws/provider";
import { WindowControl, useWindowFilter } from "./filters";

const REFRESH_MS = 15_000;

/** v1.4: posture is for one origin. Live when the window has live events, else the origin that has some. */
export function defaultOrigin(origins: Record<Origin, number> | undefined): Origin {
  if (!origins) return "live";
  if (origins.live > 0) return "live";
  if (origins.simulation > 0) return "simulation";
  if (origins.replay > 0) return "replay";
  return "live";
}

function Kpi({ label, children, foot }: { label: string; children: React.ReactNode; foot?: React.ReactNode }) {
  return (
    <div className="min-w-0 px-5 py-4">
      <dt className="text-[12.5px] text-ink-3">{label}</dt>
      <dd className="mt-1">
        <span className="font-display text-[26px] leading-8 font-semibold tracking-[-0.01em] text-ink tabular-nums">{children}</span>
        {foot ? <span className="mt-1 block text-[12px] text-ink-3">{foot}</span> : null}
      </dd>
    </div>
  );
}

function Delta({ current, previous, period }: { current: number; previous: number; period: string }) {
  const d = formatDelta(current, previous);
  const Icon = d.direction === "up" ? ArrowUpRight : d.direction === "down" ? ArrowDownRight : Minus;
  return (
    <span className="inline-flex items-center gap-1">
      <Icon className="size-3.5" aria-hidden />
      {`${d.text} vs the previous ${period}`}
    </span>
  );
}

function OpenBySeverity({ o }: { o: Overview }) {
  const max = Math.max(1, ...SEVERITIES.map((s) => o.open_alerts[s]));
  return (
    <ul className="space-y-3">
      {[...STACK].map((s) => (
        <li key={s} className="grid grid-cols-[96px_minmax(0,1fr)_40px] items-center gap-3 text-[13px]">
          <span className="inline-flex items-center gap-2 text-ink-2">
            <SeverityGlyph severity={s} />
            {SEVERITY_LABEL[s]}
          </span>
          <span className="h-2 overflow-hidden rounded-full bg-[oklch(1_0_0/0.05)]" aria-hidden>
            <span
              className="block h-full rounded-r-[4px] transition-[width] duration-500"
              style={{ width: o.open_alerts[s] ? `${Math.max(3, (o.open_alerts[s] / max) * 100)}%` : 0, background: `var(--dv-sev-${s})` }}
            />
          </span>
          <span className="text-right font-mono text-ink tabular-nums">{formatInt(o.open_alerts[s])}</span>
        </li>
      ))}
    </ul>
  );
}

export function CommandScreen() {
  const [win, setWin] = useWindowFilter("24h");
  const params = useSearchParams();
  const router = useRouter();
  const pathname = usePathname();
  const pinned = params.get("origin");
  const pinnedOrigin = pinned && isOrigin(pinned) ? pinned : null;

  // Unfiltered probe, used only for which origins have events in the window (never for posture).
  const probe = useResource(`probe|${win}`, (s) => endpoints.overview({ window: win }, s), { intervalMs: REFRESH_MS * 2 });
  const auto = defaultOrigin(probe.data?.origins);
  const origin: Origin | null = pinnedOrigin ?? (probe.status === "loading" ? null : auto);

  const setOrigin = useCallback(
    (o: Origin) => {
      const next = new URLSearchParams(params.toString());
      next.set("origin", o);
      router.replace(`${pathname}?${next.toString()}`, { scroll: false });
    },
    [params, router, pathname],
  );

  const key = origin ? `${win}|${origin}` : null;
  const overview = useResource(key, (s) => endpoints.overview({ window: win, origin }, s), { intervalMs: REFRESH_MS });
  const trends = useResource(key, (s) => endpoints.trends({ window: win, origin }, s), { intervalMs: REFRESH_MS * 2 });

  // A new or changed alert makes the overview stale; refetch at most once a second.
  const pending = useRef<number | null>(null);
  const { reload } = overview;
  const poke = useCallback(() => {
    if (pending.current !== null) return;
    pending.current = window.setTimeout(() => {
      pending.current = null;
      reload();
    }, 1000);
  }, [reload]);
  useEffect(() => () => {
    if (pending.current !== null) window.clearTimeout(pending.current);
  }, []);
  useLiveMessage("alert.created", poke);
  useLiveMessage("alert.updated", poke);
  useLiveMessage("incident.created", poke);
  useLiveMessage("incident.updated", poke);

  const o = overview.data;
  const totalOpen = o ? SEVERITIES.reduce((t, s) => t + o.open_alerts[s], 0) : 0;
  const counts = probe.data?.origins ?? null;
  const autoChoseSynthetic = !pinnedOrigin && origin && origin !== "live";
  const recent = useMemo(() => o?.recent_alerts.slice(0, 8) ?? [], [o]);
  const modules = o ? MODULE_INFO.map((m) => ({ info: m, state: o.modules.find((x) => x.module === m.id) ?? null })) : [];

  return (
    <Page>
      <PageHeader
        title="Command Centre"
        description={`Security posture, open work and the last ${WINDOW_LABEL[win]} of detections.`}
        actions={<WindowControl value={win} onChange={setWin} />}
      >
        <OriginBand counts={o?.origins} />
        {autoChoseSynthetic ? (
          <p className="text-[13px] text-ink-3">
            No live events in the last {WINDOW_LABEL[win]}, so this page shows {ORIGIN_LABEL[origin].toLowerCase()} data. Switch with “Posture for”.
          </p>
        ) : null}
      </PageHeader>

      {overview.status === "error" && !o ? (
        <ErrorState error={overview.error} onRetry={overview.reload} />
      ) : (
        <div className="space-y-5">
          <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,5fr)_minmax(0,7fr)]">
            {origin ? <Posture overview={o} origin={origin} onOrigin={setOrigin} counts={counts} /> : <Skeleton className="h-[320px] rounded-lg" />}
            <Panel>
              {o ? (
                <dl className="grid h-full grid-cols-1 divide-y divide-line sm:grid-cols-2 sm:divide-x [&>*]:border-line sm:[&>*:nth-child(n+3)]:border-t">
                  <Kpi label="Open alerts" foot={<span className="inline-flex flex-wrap gap-x-3">{(["critical", "high", "medium", "low"] as const).map((s) => (
                    <span key={s} className="inline-flex items-center gap-1" title={SEVERITY_LABEL[s]}>
                      <SeverityGlyph severity={s} />
                      <span className="font-mono text-ink-2">{formatInt(o.open_alerts[s])}</span>
                      <span className="sr-only">{SEVERITY_LABEL[s]}</span>
                    </span>
                  ))}</span>}>
                    {formatInt(totalOpen)}
                  </Kpi>
                  <Kpi label="Open incidents" foot="Of any age">
                    {formatInt(o.open_incidents)}
                  </Kpi>
                  <Kpi label={`Alerts in the last ${WINDOW_LABEL[win]}`} foot={<Delta current={o.alerts_window} previous={o.alerts_previous_window} period={WINDOW_LABEL[win]} />}>
                    {formatInt(o.alerts_window)}
                  </Kpi>
                  <Kpi label="Events in window" foot={`${formatInt(Math.round(o.events_per_second))} per second now`}>
                    {formatInt(o.events)}
                  </Kpi>
                  <Kpi label="Mean time to acknowledge" foot={o.mean_time_to_acknowledge_s == null ? "No alert acknowledged in this window" : "Raised to acknowledged, this window"}>
                    {formatDurationS(o.mean_time_to_acknowledge_s)}
                  </Kpi>
                  <Kpi label="Shown for" foot={origin === "live" ? "Sensors on the monitored network" : "Not live traffic"}>
                    {origin ? (origin === "live" ? "Live network" : <OriginStamp origin={origin} />) : "–"}
                  </Kpi>
                </dl>
              ) : (
                <div className="grid gap-4 p-5 sm:grid-cols-2">
                  {Array.from({ length: 6 }, (_, i) => (
                    <Skeleton key={i} className="h-16" />
                  ))}
                </div>
              )}
            </Panel>
          </div>

          <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
            <ChartFrame
              id="trend-title"
              className="xl:col-span-2"
              title="Alerts over time"
              description="Alerts raised per interval, by severity. Critical sits on the baseline."
              chart={
                trends.status === "error" && !trends.data ? (
                  <ErrorState error={trends.error} onRetry={trends.reload} />
                ) : trends.data ? (
                  <SeverityTrend series={trends.data.series} window={win} />
                ) : (
                  <Skeleton className="h-[250px]" />
                )
              }
              table={
                trends.data ? (
                  <DataTable
                    caption="Alerts per interval by severity"
                    columns={[{ key: "ts", label: "Interval (UTC)" }, ...STACK.map((s) => ({ key: s, label: SEVERITY_LABEL[s], align: "right" as const }))]}
                    rows={trends.data.series
                      .filter((p) => STACK.some((s) => p[s] > 0))
                      .map((p) => ({ ts: formatClock(p.ts), ...Object.fromEntries(STACK.map((s) => [s, formatInt(p[s])])) }))}
                  />
                ) : null
              }
            />
            <Panel>
              <PanelHeader title="Open alerts by severity" description="Any age" />
              <PanelBody>{o ? <OpenBySeverity o={o} /> : <SkeletonRows rows={5} />}</PanelBody>
            </Panel>
          </div>

          <div className="grid grid-cols-1 items-start gap-5 xl:grid-cols-3">
            <Panel className="xl:col-span-2" aria-labelledby="recent-title">
              <PanelHeader
                id="recent-title"
                title="Recent alerts"
                description={`Newest raised in the last ${WINDOW_LABEL[win]}.`}
                actions={
                  <ButtonLink href="/live" size="sm" variant="quiet">
                    Open the live monitor
                  </ButtonLink>
                }
              />
              <PanelBody>
                {!o ? (
                  <SkeletonRows rows={5} />
                ) : recent.length === 0 ? (
                  <EmptyState icon={ShieldCheck} title={`No alerts in the last ${WINDOW_LABEL[win]}`}>
                    Detections from {origin === "live" ? "the monitored network" : `${origin} runs`} appear here as they are raised.
                  </EmptyState>
                ) : (
                  <AlertFeed rows={recent} fresh={new Set()} />
                )}
              </PanelBody>
            </Panel>

            <div className="space-y-5">
              <Panel aria-labelledby="incidents-title">
                <PanelHeader id="incidents-title" title="Top open incidents" description="By risk, any age" />
                <PanelBody>
                  {!o ? (
                    <SkeletonRows rows={3} />
                  ) : o.top_incidents.length === 0 ? (
                    <EmptyState icon={FolderSearch} title="No open incidents">
                      Correlated alerts become incidents. None are open for this origin.
                    </EmptyState>
                  ) : (
                    <ul className="divide-y divide-line">
                      {o.top_incidents.map((i) => (
                        <li key={i.id} data-origin={i.origin}>
                          <Link href={`/incidents/${encodeURIComponent(i.id)}`} className="block rounded-sm py-3 hover:bg-[oklch(1_0_0/0.025)]">
                            <span className="flex items-center gap-2">
                              <SeverityBadge severity={i.severity} />
                              <span className="font-mono text-[12px] text-ink-3">{i.ref}</span>
                              <span className="ml-auto">
                                <OriginStamp origin={i.origin} size="xs" />
                              </span>
                            </span>
                            <span className="mt-1.5 block text-[13.5px] font-medium text-ink">{i.title}</span>
                            <span className="mt-0.5 block text-[12px] text-ink-3">
                              {formatInt(i.alert_count)} {i.alert_count === 1 ? "alert" : "alerts"} · {formatInt(i.asset_count)} {i.asset_count === 1 ? "asset" : "assets"} · updated {formatRelative(i.updated_at)}
                            </span>
                          </Link>
                        </li>
                      ))}
                    </ul>
                  )}
                </PanelBody>
              </Panel>

              <Panel aria-labelledby="modules-title">
                <PanelHeader id="modules-title" title="Modules" description="As the API reports them" />
                <PanelBody>
                  {!o ? (
                    <SkeletonRows rows={6} />
                  ) : (
                    <ul className="divide-y divide-line">
                      {modules.map(({ info, state }) => (
                        <li key={info.id} className="flex items-start gap-3 py-2.5" data-module={info.id} data-state={state?.state ?? "unreported"}>
                          <span className="w-[72px] shrink-0 pt-px font-display text-[12.5px] font-semibold tracking-[0.06em] text-ink">{info.name}</span>
                          <span className="min-w-0 flex-1">
                            {state ? (
                              <StatusDot state={state.state} label={state.state === "operational" ? "Operational" : state.state === "degraded" ? "Degraded" : "Idle"} />
                            ) : (
                              <span className="text-[13px] text-ink-3">{info.id === "levi" ? "Not reported separately; its correlation shows in incidents" : "Not reported"}</span>
                            )}
                            <span className={cn("mt-0.5 block text-[12px] leading-4 text-ink-3")}>{state?.detail ?? info.role}</span>
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </PanelBody>
              </Panel>
            </div>
          </div>
        </div>
      )}
    </Page>
  );
}
