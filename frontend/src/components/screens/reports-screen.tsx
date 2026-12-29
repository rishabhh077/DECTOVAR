"use client";

import { FileText } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { ChartFrame } from "@/components/charts/chart-frame";
import { CreateReport } from "@/components/reports/create-report";
import { DetectionsChart, DetectionsTable } from "@/components/reports/detections";
import { DownloadButtons, ReportOrigins } from "@/components/reports/parts";
import { Page, PageHeader } from "@/components/shell/page";
import { Button } from "@/components/ui/button";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import { useResource } from "@/lib/api/use-resource";
import { WINDOW_LABEL } from "@/lib/domain";
import { formatDateTime, formatRelative } from "@/lib/format";
import { OriginControl, WindowControl, originParam, useOriginFilter, useWindowFilter } from "./filters";

const PAGE = 25;
type ListOrigin = "all" | "live" | "replay" | "simulation";

export function ReportsScreen() {
  const [win, setWin] = useWindowFilter("24h");
  const [origin, setOrigin] = useOriginFilter();
  const [listOrigin, setListOrigin] = useState<ListOrigin>("all");
  const [offset, setOffset] = useState(0);

  const det = useResource(`detections:${win}:${origin}`, (s) => endpoints.detections({ window: win, origin: originParam(origin) }, s));
  const reports = useResource(`reports:${listOrigin}:${offset}`, (s) =>
    endpoints.reports({ origin: listOrigin === "all" ? null : listOrigin, limit: PAGE, offset }, s),
  );
  const rules = det.data?.rules.filter((r) => r.alerts > 0) ?? [];

  return (
    <Page>
      <PageHeader
        title="Reports & Analytics"
        description="How each rule is performing, and reports you can hand to someone else. Every report states the origins of everything in it."
      />

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_420px]">
        <div className="min-w-0 space-y-5">
          <ChartFrame
            id="detections-title"
            title="Detections by rule"
            description={`Alerts raised in the last ${WINDOW_LABEL[win]}, by how triage ended.`}
            actions={
              <div className="flex flex-wrap gap-2">
                <WindowControl value={win} onChange={setWin} />
                <OriginControl value={origin} onChange={setOrigin} />
              </div>
            }
            chart={
              det.status === "loading" ? (
                <SkeletonRows rows={6} />
              ) : det.status === "error" && !det.data ? (
                <ErrorState error={det.error} onRetry={det.reload} />
              ) : rules.length === 0 ? (
                <EmptyState title="No rule fired in this window">
                  Widen the window, or start a simulation from Live Monitoring. Rules with no alerts are left out.
                </EmptyState>
              ) : (
                <DetectionsChart rules={rules} />
              )
            }
            table={<DetectionsTable rules={rules} />}
          />

          <Panel aria-labelledby="reports-title">
            <PanelHeader
              id="reports-title"
              title="Reports"
              description="Snapshots taken when they were created. Newest first."
              actions={
                <Segmented
                  label="Reports containing"
                  value={listOrigin}
                  onChange={(v) => {
                    setListOrigin(v);
                    setOffset(0);
                  }}
                  options={[
                    { value: "all", label: "Any origin" },
                    { value: "live", label: "Live" },
                    { value: "replay", label: "Replay" },
                    { value: "simulation", label: "Simulation" },
                  ]}
                />
              }
            />
            {reports.status === "loading" ? (
              <PanelBody>
                <SkeletonRows rows={4} />
              </PanelBody>
            ) : reports.status === "error" && !reports.data ? (
              <PanelBody>
                <ErrorState error={reports.error} onRetry={reports.reload} />
              </PanelBody>
            ) : reports.data?.items.length === 0 ? (
              <PanelBody>
                <EmptyState icon={FileText} title={listOrigin === "all" ? "No reports yet" : "No report contains that origin"}>
                  Create a summary of a window, or a report on one incident. It is stored as a snapshot and can be downloaded as PDF, CSV or JSON.
                </EmptyState>
              </PanelBody>
            ) : (
              <ul className="divide-y divide-line border-t border-line" aria-label="Reports">
                {reports.data?.items.map((r) => (
                  <li key={r.id} className="flex flex-col gap-3 px-5 py-4 lg:flex-row lg:items-center lg:justify-between">
                    <div className="min-w-0">
                      <Link href={`/reports/${r.id}`} className="text-[14px] font-medium break-words text-ink hover:text-cyan">
                        {r.title}
                      </Link>
                      <p className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12.5px] text-ink-3">
                        <span className="rounded-sm border border-line px-1.5 text-[11.5px] text-ink-2">{r.kind === "summary" ? "Summary" : "Incident"}</span>
                        {r.window ? <span>last {WINDOW_LABEL[r.window as keyof typeof WINDOW_LABEL] ?? r.window}</span> : null}
                        <ReportOrigins origins={r.origins} />
                        <span title={formatDateTime(r.created_at)}>
                          {r.created_by.name}, {formatRelative(r.created_at)}
                        </span>
                      </p>
                    </div>
                    <DownloadButtons reportId={r.id} compact />
                  </li>
                ))}
              </ul>
            )}
            {reports.data && reports.data.total > PAGE ? (
              <div className="flex items-center justify-between gap-3 border-t border-line px-5 py-3">
                <Button size="sm" variant="quiet" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                  Previous page
                </Button>
                <span className="text-[12.5px] text-ink-3">
                  {offset + 1}–{Math.min(offset + PAGE, reports.data.total)} of {reports.data.total}
                </span>
                <Button size="sm" variant="quiet" disabled={offset + PAGE >= reports.data.total} onClick={() => setOffset(offset + PAGE)}>
                  Next page
                </Button>
              </div>
            ) : null}
          </Panel>
        </div>

        <aside className="min-w-0" aria-label="Create a report">
          <Panel aria-labelledby="create-title" className="xl:sticky xl:top-20">
            <PanelHeader id="create-title" title="Create a report" description="A summary covers a window; an incident report covers one incident in full." />
            <PanelBody>
              <CreateReport />
            </PanelBody>
          </Panel>
        </aside>
      </div>
    </Page>
  );
}
