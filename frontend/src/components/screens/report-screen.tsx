"use client";

import { ArrowLeft, FlaskConical, Radio } from "lucide-react";
import Link from "next/link";
import type { ReactNode } from "react";
import { alertSource } from "@/components/live/alert-feed";
import { IncidentStatusBadge } from "@/components/incidents/status";
import { InvestigationLog } from "@/components/incidents/timeline";
import { DetectionsTable } from "@/components/reports/detections";
import { DownloadButtons, ReportOrigins } from "@/components/reports/parts";
import { Page } from "@/components/shell/page";
import { Exhibit } from "@/components/ui/exhibit";
import { OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { RiskScore, SeverityBadge, SeverityGlyph } from "@/components/ui/severity";
import { Skeleton, SkeletonRows } from "@/components/ui/skeleton";
import { ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import { readContent, shownOf, type IncidentContent, type SummaryContent } from "@/lib/api/report-content";
import type { Alert, Incident, ReportDetail } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { cn } from "@/lib/cn";
import { ACTION_STATUS_LABEL, ALERT_STATUS_LABEL, ORIGIN_LABEL, ORIGINS, SEVERITIES, SEVERITY_LABEL, WINDOW_LABEL, type AlertStatus } from "@/lib/domain";
import { formatDateTime, formatInt } from "@/lib/format";

export function ReportScreen({ reportId }: { reportId: string }) {
  const res = useResource(`report:${reportId}`, (s) => endpoints.report(reportId, s));

  if (res.status === "loading") {
    return (
      <Page>
        <BackLink />
        <Skeleton className="h-9 w-[50%]" />
        <Panel className="mt-6 p-5">
          <SkeletonRows rows={8} />
        </Panel>
      </Page>
    );
  }
  if (res.status === "error" && !res.data) {
    return (
      <Page>
        <BackLink />
        <ErrorState error={res.error} onRetry={res.reload} title={res.error.status === 404 ? "There's no report with this id" : undefined} />
      </Page>
    );
  }
  const r = res.data as ReportDetail;
  const c = readContent(r.content);

  return (
    <Page className="max-w-[1280px]">
      <BackLink />
      <header className="mb-6 flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div className="min-w-0 max-w-[80ch]">
          <div className="flex flex-wrap items-center gap-2">
            <Exhibit mark={r.kind === "summary" ? "SUMMARY" : "INCIDENT REPORT"} source={`Snapshot of ${formatDateTime(r.created_at)}`} />
            <ReportOrigins origins={r.origins} />
          </div>
          <h1 className="mt-3 font-display text-[26px] leading-8 font-semibold tracking-[-0.02em] break-words text-ink sm:text-[28px] sm:leading-9">{r.title}</h1>
          <p className="mt-1.5 text-[13px] text-ink-3">
            Created by {r.created_by.name}
            {r.window ? ` · covers the last ${WINDOW_LABEL[r.window as keyof typeof WINDOW_LABEL] ?? r.window}` : ""}
            {c?.kind === "summary" && c.window_start ? ` from ${formatDateTime(c.window_start)}` : ""}
            {c?.kind === "summary" ? ` · ${c.origin_filter ? `${ORIGIN_LABEL[c.origin_filter]} only` : "all origins"}` : ""}
          </p>
        </div>
        <DownloadButtons reportId={r.id} size="md" />
      </header>

      {c ? <OriginStatement origins={c.origins} statement={c.origin_statement} /> : null}

      {c?.kind === "summary" ? (
        <SummaryBody c={c} />
      ) : c?.kind === "incident" ? (
        <IncidentBody c={c} />
      ) : (
        <Panel className="mt-5 p-5">
          <p className="text-[14px] text-ink-2">This page can&apos;t lay out this report&apos;s content. The PDF, CSV and JSON downloads carry it in full.</p>
        </Panel>
      )}
    </Page>
  );
}

/** The report's own statement of what it is made of, shown first and in the origin's style. */
function OriginStatement({ origins, statement }: { origins: SummaryContent["origins"]; statement: string }) {
  const synthetic = origins.some((o) => o !== "live");
  return (
    <div
      role="note"
      className={cn(
        "mb-5 flex items-start gap-3 rounded-md border px-4 py-3 text-[13.5px] leading-6",
        synthetic ? "dv-hatch border-[oklch(0.8_0.09_305/0.45)] bg-origin-dim text-origin" : "border-[oklch(0.82_0.12_212/0.3)] bg-[oklch(0.82_0.12_212/0.06)] text-ink-2",
      )}
    >
      {synthetic ? <FlaskConical className="mt-1 size-4 shrink-0" aria-hidden /> : <Radio className="mt-1 size-4 shrink-0 text-cyan" aria-hidden />}
      <p className={synthetic ? "text-[oklch(0.88_0.05_305)]" : undefined}>{statement}</p>
    </div>
  );
}

function Stat({ label, value, children }: { label: string; value: ReactNode; children?: ReactNode }) {
  return (
    <div className="px-5 py-4">
      <dt className="text-[12.5px] text-ink-3">{label}</dt>
      <dd className="mt-1 font-display text-[26px] leading-8 font-semibold text-ink tabular-nums">{value}</dd>
      {children}
    </div>
  );
}

function SummaryBody({ c }: { c: SummaryContent }) {
  const maxSev = Math.max(1, ...SEVERITIES.map((s) => c.alerts.by_severity[s] ?? 0));
  const byOrigin = ORIGINS.filter((o) => (c.events.by_origin[o] ?? 0) > 0);
  return (
    <div className="space-y-5">
      <Panel>
        <dl className="grid grid-cols-1 divide-line sm:grid-cols-3 sm:divide-x">
          <Stat label="Flows" value={formatInt(c.events.flows)} />
          <Stat label="Authentication events" value={formatInt(c.events.auth_events)} />
          <Stat label="Alerts" value={formatInt(c.alerts.total)} />
        </dl>
        {byOrigin.length ? (
          <p className="border-t border-line px-5 py-2.5 text-[12.5px] text-ink-3">
            Records by origin (flows, authentication events and alerts):{" "}
            {byOrigin.map((o, i) => (
              <span key={o} className="text-ink-2">
                {i ? ", " : ""}
                {formatInt(c.events.by_origin[o] ?? 0)} {ORIGIN_LABEL[o].toLowerCase()}
              </span>
            ))}
          </p>
        ) : null}
      </Panel>

      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <Panel aria-labelledby="rs-sev">
          <PanelHeader id="rs-sev" title="Alerts by severity" />
          <PanelBody>
            <table className="w-full text-[13px]">
              <caption className="sr-only">Alerts by severity in this report</caption>
              <tbody>
                {[...SEVERITIES].reverse().map((s) => {
                  const n = c.alerts.by_severity[s] ?? 0;
                  return (
                    <tr key={s} className="border-t border-line first:border-t-0">
                      <th scope="row" className="w-32 py-2 text-left font-normal">
                        <span className="inline-flex items-center gap-2 text-ink-2">
                          <SeverityGlyph severity={s} />
                          {SEVERITY_LABEL[s]}
                        </span>
                      </th>
                      <td className="py-2">
                        <span className="block h-2 rounded-r-[4px]" style={{ width: `${(n / maxSev) * 100}%`, minWidth: n ? 4 : 0, background: `var(--dv-sev-${s})` }} aria-hidden />
                      </td>
                      <td className="w-14 py-2 text-right font-mono text-ink tabular-nums">{formatInt(n)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </PanelBody>
        </Panel>
        <Panel aria-labelledby="rs-status">
          <PanelHeader id="rs-status" title="Alerts by status" />
          <PanelBody>
            {Object.keys(c.alerts.by_status).length === 0 ? (
              <p className="text-[13px] text-ink-3">No alerts in this window.</p>
            ) : (
              <dl className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 gap-y-2 text-[13px]">
                {Object.entries(c.alerts.by_status).map(([k, v]) => (
                  <div key={k} className="contents">
                    <dt className="text-ink-2">{ALERT_STATUS_LABEL[k as AlertStatus] ?? k}</dt>
                    <dd className="text-right font-mono text-ink tabular-nums">{formatInt(v)}</dd>
                  </div>
                ))}
              </dl>
            )}
          </PanelBody>
        </Panel>
      </div>

      <Panel aria-labelledby="rs-inc">
        <PanelHeader id="rs-inc" title="Incidents" meta={<Shown n={c.incidents.length} total={c.incidents_total} />} description="Opened or updated in the window, highest risk first." />
        <IncidentRows items={c.incidents} total={c.incidents_total} />
      </Panel>

      <Panel aria-labelledby="rs-notable">
        <PanelHeader id="rs-notable" title="Notable alerts" meta={<Shown n={c.notable_alerts.length} total={c.notable_alerts_total} />} description="High and critical, highest risk first." />
        <AlertRows items={c.notable_alerts} total={c.notable_alerts_total} />
      </Panel>

      <Panel aria-labelledby="rs-det">
        <PanelHeader id="rs-det" title="Detections by rule" />
        <PanelBody>{c.detections.length ? <DetectionsTable rules={c.detections} /> : <p className="text-[13px] text-ink-3">No rule fired in this window.</p>}</PanelBody>
      </Panel>
    </div>
  );
}

function IncidentBody({ c }: { c: IncidentContent }) {
  const i = c.incident;
  return (
    <div className="space-y-5">
      <Panel aria-labelledby="ri-case">
        <PanelHeader
          id="ri-case"
          title={
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-emerald">{i.ref}</span>
              {i.title}
            </span>
          }
          meta={
            <span className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={i.severity} />
              <IncidentStatusBadge status={i.status} />
              <OriginStamp origin={i.origin} showLive />
            </span>
          }
        />
        <PanelBody className="space-y-4">
          <p className="max-w-[80ch] text-[14.5px] leading-7 break-words text-ink">{i.summary.text}</p>
          {i.correlation ? (
            <p className="text-[13px] text-ink-2">
              <span className="text-ink-3">Correlated because: </span>
              {i.correlation.reason}. Shared: <span className="font-mono">{i.correlation.keys.map((k) => k.replace(/^ip:/, "")).join(", ")}</span>
            </p>
          ) : null}
          <Link href={`/incidents/${i.id}`} className="inline-block text-[13px] text-cyan hover:underline">
            Open the live incident
          </Link>
        </PanelBody>
      </Panel>
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel aria-labelledby="ri-alerts">
          <PanelHeader id="ri-alerts" title="Alerts" meta={<Shown n={i.alerts.length} total={i.alert_count} />} />
          <AlertRows items={i.alerts} total={i.alert_count} />
        </Panel>
        <Panel aria-labelledby="ri-log">
          <PanelHeader id="ri-log" title="Timeline" description="As it stood when the report was taken." />
          <PanelBody>
            <InvestigationLog entries={i.timeline} />
          </PanelBody>
        </Panel>
      </div>
      <Panel aria-labelledby="ri-actions">
        <PanelHeader id="ri-actions" title="Response actions" description="DECTOVAR executes nothing; these were carried out, or are to be carried out, by people." />
        <PanelBody>
          {i.actions.length === 0 ? (
            <p className="text-[13px] text-ink-3">None were proposed.</p>
          ) : (
            <ul className="space-y-2 text-[13px]">
              {i.actions.map((a) => (
                <li key={a.id} className="flex flex-wrap gap-x-3">
                  <span className="text-ink">{a.title}</span>
                  <span className="text-ink-3">{ACTION_STATUS_LABEL[a.status]}</span>
                </li>
              ))}
            </ul>
          )}
        </PanelBody>
      </Panel>
    </div>
  );
}

function Shown({ n, total }: { n: number; total?: number }) {
  return <span className="rounded-sm bg-[oklch(1_0_0/0.06)] px-1.5 font-mono text-[12px] text-ink-2 tabular-nums">{shownOf(n, total)}</span>;
}

function CutNote({ n, total, what }: { n: number; total?: number; what: string }) {
  if (total == null || total <= n) return null;
  return (
    <p className="border-t border-line px-5 py-2.5 text-[12.5px] text-ink-3">
      The report lists {formatInt(n)} of {formatInt(total)} {what}. The rest are counted above and are in the API.
    </p>
  );
}

function IncidentRows({ items, total }: { items: Incident[]; total?: number }) {
  if (items.length === 0) return <PanelBody><p className="text-[13px] text-ink-3">No incident was opened or updated in this window.</p></PanelBody>;
  return (
    <>
      <ul className="divide-y divide-line border-t border-line">
        {items.map((i) => (
          <li key={i.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-5 py-3 text-[13px]">
            <Link href={`/incidents/${i.id}`} className="font-mono font-semibold text-emerald hover:underline">
              {i.ref}
            </Link>
            <span className="min-w-0 flex-1 break-words text-ink">{i.title}</span>
            <SeverityBadge severity={i.severity} />
            <IncidentStatusBadge status={i.status} />
            <OriginStamp origin={i.origin} size="xs" />
          </li>
        ))}
      </ul>
      <CutNote n={items.length} total={total} what="incidents" />
    </>
  );
}

function AlertRows({ items, total }: { items: Alert[]; total?: number }) {
  if (items.length === 0) return <PanelBody><p className="text-[13px] text-ink-3">None.</p></PanelBody>;
  return (
    <>
      <ul className="divide-y divide-line border-t border-line">
        {items.map((a) => (
          <li key={a.id} className="flex items-start gap-3 px-5 py-3 text-[13px]">
            <SeverityGlyph severity={a.severity} className="mt-1" />
            <span className="min-w-0 flex-1">
              <Link href={`/alerts/${a.id}`} className="break-words text-ink hover:text-cyan">
                {a.title}
              </Link>
              <span className="mt-0.5 flex flex-wrap gap-x-2.5 text-[12px] text-ink-3">
                <span className="font-mono">{alertSource(a)}</span>
                <span>{formatDateTime(a.created_at)}</span>
                <OriginStamp origin={a.origin} size="xs" />
              </span>
            </span>
            <RiskScore score={a.risk_score} />
          </li>
        ))}
      </ul>
      <CutNote n={items.length} total={total} what="alerts" />
    </>
  );
}

function BackLink() {
  return (
    <Link href="/reports" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-ink-3 hover:text-ink">
      <ArrowLeft className="size-3.5" aria-hidden />
      Reports & Analytics
    </Link>
  );
}
