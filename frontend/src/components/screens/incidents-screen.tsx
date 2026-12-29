"use client";

import { FolderSearch, Search } from "lucide-react";
import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import { AlertFeed } from "@/components/live/alert-feed";
import { IncidentStatusBadge } from "@/components/incidents/status";
import { Page, PageHeader } from "@/components/shell/page";
import { Button, ButtonLink } from "@/components/ui/button";
import { Input } from "@/components/ui/field";
import { OriginStamp } from "@/components/ui/origin";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { RiskScore, SeverityBadge } from "@/components/ui/severity";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { Incident } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { WINDOWS, WINDOW_LABEL, type AlertStatus, type IncidentStatus } from "@/lib/domain";
import { formatInt, formatRelative } from "@/lib/format";
import { useQueryState } from "@/lib/use-query-state";
import { useLiveMessage } from "@/lib/ws/provider";
import { OriginControl, originParam, useOriginFilter } from "./filters";

const PAGE = 50;
const LIST_WINDOWS = ["all", ...WINDOWS] as const;
type ListWindow = (typeof LIST_WINDOWS)[number];
const VIEWS = ["incidents", "alerts"] as const;
const INCIDENT_SCOPES = ["active", "done", "all"] as const;
const ALERT_SCOPES = ["triage", "all"] as const;

const INCIDENT_SCOPE_STATUS: Record<(typeof INCIDENT_SCOPES)[number], IncidentStatus[] | undefined> = {
  active: ["open", "investigating", "contained"],
  done: ["resolved", "closed"],
  all: undefined,
};
const ALERT_SCOPE_STATUS: Record<(typeof ALERT_SCOPES)[number], AlertStatus[] | undefined> = {
  triage: ["open", "acknowledged"],
  all: undefined,
};

export function IncidentsScreen() {
  const router = useRouter();
  const params = useSearchParams();
  const legacyAlert = params.get("alert");
  useEffect(() => {
    if (legacyAlert) router.replace(`/alerts/${encodeURIComponent(legacyAlert)}`);
  }, [legacyAlert, router]);

  const [view, setView] = useQueryState("view", "incidents", VIEWS);
  // D17: open work of any age stays visible, so the lists default to all time and send no window.
  const [win, setWin] = useQueryState<ListWindow>("window", "all", LIST_WINDOWS);
  const windowParam = win === "all" ? undefined : win;
  const [origin, setOrigin] = useOriginFilter();
  const [incScope, setIncScope] = useQueryState("scope", "active", INCIDENT_SCOPES);
  const [alertScope, setAlertScope] = useQueryState("triage", "triage", ALERT_SCOPES);
  const [q, setQ] = useState(params.get("q") ?? "");
  const [query, setQuery] = useState(q.trim());
  const [offset, setOffset] = useState(0);

  useEffect(() => {
    const t = window.setTimeout(() => setQuery(q.trim()), 250);
    return () => window.clearTimeout(t);
  }, [q]);
  const filterKey = `${view}|${win}|${origin}|${incScope}|${alertScope}|${query}`;
  const lastKey = useRef(filterKey);
  useEffect(() => {
    if (lastKey.current !== filterKey) {
      lastKey.current = filterKey;
      setOffset(0);
    }
  }, [filterKey]);

  const incidents = useResource(view === "incidents" ? `incidents:${filterKey}:${offset}` : null, (s) =>
    endpoints.incidents(
      { window: windowParam, origin: originParam(origin), status: INCIDENT_SCOPE_STATUS[incScope], q: query || undefined, limit: PAGE, offset },
      s,
    ),
  );
  const alerts = useResource(view === "alerts" ? `alerts:${filterKey}:${offset}` : null, (s) =>
    endpoints.alertList(
      {
        window: windowParam,
        origin: originParam(origin),
        status: ALERT_SCOPE_STATUS[alertScope],
        q: query || undefined,
        sort: "created_at",
        order: "desc",
        limit: PAGE,
        offset,
      },
      s,
    ),
  );

  // New work appears without a manual refresh; at most once a second.
  const last = useRef(0);
  const nudge = () => {
    const now = Date.now();
    if (now - last.current < 1000) return;
    last.current = now;
    if (view === "incidents") incidents.reload();
    else alerts.reload();
  };
  useLiveMessage("incident.created", nudge);
  useLiveMessage("incident.updated", nudge);
  useLiveMessage("alert.created", () => view === "alerts" && nudge());
  useLiveMessage("alert.updated", () => view === "alerts" && nudge());

  const active = view === "incidents" ? incidents : alerts;
  const total = active.data?.total ?? 0;
  const shown = view === "incidents" ? (incidents.data?.items.length ?? 0) : (alerts.data?.items.length ?? 0);

  return (
    <Page>
      <PageHeader
        title="Incident Investigation"
        description="Correlated incidents and the alerts behind them. Open one to see its evidence, timeline and why its alerts belong together."
        actions={
          <Segmented
            label="Show"
            size="md"
            value={view}
            onChange={setView}
            options={[
              { value: "incidents", label: "Incidents" },
              { value: "alerts", label: "Alerts" },
            ]}
          />
        }
      >
        <div className="flex flex-wrap items-center gap-2">
          <Segmented
            label="Time window"
            value={win}
            onChange={setWin}
            options={[
              { value: "all", label: "All time", title: "Any age: older open work stays visible" },
              ...WINDOWS.map((w) => ({ value: w, label: w, title: `Last ${WINDOW_LABEL[w]}` })),
            ]}
          />
          <OriginControl value={origin} onChange={setOrigin} />
          {view === "incidents" ? (
            <Segmented
              label="Incident status"
              value={incScope}
              onChange={setIncScope}
              options={[
                { value: "active", label: "Active", title: "Open, investigating or contained" },
                { value: "done", label: "Resolved or closed" },
                { value: "all", label: "Any status" },
              ]}
            />
          ) : (
            <Segmented
              label="Alert status"
              value={alertScope}
              onChange={setAlertScope}
              options={[
                { value: "triage", label: "Needs triage", title: "Open or acknowledged" },
                { value: "all", label: "Any status" },
              ]}
            />
          )}
          <label className="relative ml-auto w-full sm:w-64">
            <span className="sr-only">{view === "incidents" ? "Search incidents" : "Search alerts"}</span>
            <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-3" aria-hidden />
            <Input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder={view === "incidents" ? "Ref, title or address" : "Title, rule or address"}
              className="h-8 pl-9 text-[13px]"
            />
          </label>
        </div>
      </PageHeader>

      <Panel aria-labelledby="list-title">
        <PanelHeader
          id="list-title"
          title={view === "incidents" ? "Incidents" : "Alerts"}
          meta={
            active.data ? (
              <span className="text-[12.5px] text-ink-3">
                {shown < total ? `${formatInt(offset + 1)}–${formatInt(offset + shown)} of ${formatInt(total)}` : `${formatInt(total)}`}{" "}
                {win === "all" ? "in total" : `in the last ${WINDOW_LABEL[win]}`}
              </span>
            ) : null
          }
          description={view === "incidents" ? "Highest severity first within each status." : "Newest first. Open one to triage it."}
        />
        {active.status === "loading" ? (
          <div className="px-5 pb-5">
            <SkeletonRows rows={6} />
          </div>
        ) : active.status === "error" && !active.data ? (
          <div className="px-5 pb-5">
            <ErrorState error={active.error} onRetry={active.reload} />
          </div>
        ) : total === 0 ? (
          <div className="px-5 pb-5">
            <EmptyState icon={FolderSearch} title={view === "incidents" ? "No incidents match" : "No alerts match"}>
              {query
                ? "Nothing matches that search. Try an address or a ref like INC-0001."
                : `Nothing ${win === "all" ? "at all" : `in the last ${WINDOW_LABEL[win]}`} with these filters. ${win === "all" ? "Start" : "Widen the window, or start"} a simulation from Live Monitoring to see correlation open one.`}
            </EmptyState>
            <div className="mt-3">
              <ButtonLink href="/live" variant="secondary" size="sm">
                Go to Live Monitoring
              </ButtonLink>
            </div>
          </div>
        ) : view === "incidents" ? (
          <IncidentList items={incidents.data?.items ?? []} />
        ) : (
          <div className="border-t border-line px-5">
            <AlertFeed rows={alerts.data?.items ?? []} fresh={new Set()} />
          </div>
        )}
        {total > PAGE ? (
          <div className="flex items-center justify-between gap-3 border-t border-line px-5 py-3">
            <Button size="sm" variant="quiet" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
              Previous page
            </Button>
            <span className="text-[12.5px] text-ink-3">
              Page {Math.floor(offset / PAGE) + 1} of {Math.ceil(total / PAGE)}
            </span>
            <Button size="sm" variant="quiet" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
              Next page
            </Button>
          </div>
        ) : null}
      </Panel>
    </Page>
  );
}

function IncidentList({ items }: { items: Incident[] }) {
  return (
    <ul className="divide-y divide-line border-t border-line" aria-label="Incidents">
      {items.map((i) => (
        <li key={i.id}>
          <Link
            href={`/incidents/${i.id}`}
            className="group grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-2 px-5 py-3.5 transition-colors hover:bg-[oklch(1_0_0/0.03)] lg:grid-cols-[96px_minmax(0,1fr)_140px_150px_110px] lg:items-center"
          >
            <span className="flex items-center gap-2 lg:block">
              <span className="font-mono text-[12.5px] font-semibold text-emerald">{i.ref}</span>
              <span className="lg:mt-1 lg:block">
                <OriginStamp origin={i.origin} size="xs" />
              </span>
            </span>
            <span className="col-span-2 row-start-2 min-w-0 lg:col-span-1 lg:col-start-2 lg:row-start-1">
              <span className="block text-[14px] leading-5 font-medium break-words text-ink group-hover:text-cyan">{i.title}</span>
              <span className="mt-1 block truncate text-[12.5px] text-ink-3">
                {formatInt(i.alert_count)} {i.alert_count === 1 ? "alert" : "alerts"} · {formatInt(i.asset_count)} {i.asset_count === 1 ? "asset" : "assets"}
                {i.src_ips.length ? ` · from ${i.src_ips.slice(0, 3).join(", ")}${i.src_ips.length > 3 ? ` +${i.src_ips.length - 3}` : ""}` : ""}
              </span>
            </span>
            <span className="col-start-2 row-start-1 flex items-center justify-end gap-2 lg:col-start-3 lg:justify-start">
              <SeverityBadge severity={i.severity} />
              <span className="hidden lg:inline-flex">
                <RiskScore score={i.risk_score} />
              </span>
            </span>
            <span className="col-span-2 flex flex-wrap items-center gap-x-3 gap-y-1 lg:col-span-1 lg:col-start-4 lg:row-start-1">
              <IncidentStatusBadge status={i.status} />
              <span className="text-[12.5px] text-ink-3">{i.assignee ? i.assignee.name : "Unassigned"}</span>
            </span>
            <span className="hidden text-right text-[12.5px] text-ink-3 lg:col-start-5 lg:row-start-1 lg:block">
              <span className="block">Updated</span>
              <span className="text-ink-2">{formatRelative(i.updated_at)}</span>
            </span>
          </Link>
        </li>
      ))}
    </ul>
  );
}
