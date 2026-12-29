"use client";

import { ArrowLeft, ArrowUpRight, Link2, Server } from "lucide-react";
import Link from "next/link";
import { useRef, useState, type ReactNode } from "react";
import { ChartFrame } from "@/components/charts/chart-frame";
import { alertSource } from "@/components/live/alert-feed";
import { NoteForm } from "@/components/incidents/notes";
import { CreateIncidentReportButton } from "@/components/reports/create-report";
import { AlertStatusBadge, IncidentStatusBadge, StatusMenu } from "@/components/incidents/status";
import { AttackProgression, InvestigationLog, ProgressionTable } from "@/components/incidents/timeline";
import { useAct } from "@/components/incidents/use-act";
import { Page } from "@/components/shell/page";
import { ActionCard, ProposeActionForm } from "@/components/response/actions";
import { Button } from "@/components/ui/button";
import { Exhibit } from "@/components/ui/exhibit";
import { Select, useFieldId } from "@/components/ui/field";
import { OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { RiskScore, SeverityBadge, SeverityGlyph } from "@/components/ui/severity";
import { Skeleton, SkeletonRows } from "@/components/ui/skeleton";
import { ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { IncidentDetail } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { INCIDENT_STATUS_LABEL, incidentTransitions, ORIGIN_LABEL, type IncidentStatus } from "@/lib/domain";
import { formatDateTime, formatInt, formatRelative } from "@/lib/format";
import { can, refusalReason } from "@/lib/roles";
import { useSession } from "@/lib/session";
import { useLiveMessage } from "@/lib/ws/provider";

const STATUS_HINT: Record<IncidentStatus, string> = {
  open: "Not yet picked up",
  investigating: "Someone is working it",
  contained: "The activity is stopped or boxed in",
  resolved: "Cause dealt with",
  closed: "Nothing further to do",
};

const KIND_LABEL: Record<string, string> = {
  server: "Server",
  workstation: "Workstation",
  network: "Network device",
  iot: "IoT device",
  unknown: "Unknown kind",
};

export function IncidentScreen({ incidentId }: { incidentId: string }) {
  const { user } = useSession();
  const res = useResource(`incident:${incidentId}`, (s) => endpoints.incident(incidentId, s));
  const related = useResource(`related:${incidentId}`, (s) => endpoints.related(incidentId, s));
  const canTriage = can(user?.role, "triage");
  const people = useResource(canTriage ? "assignable" : null, (s) => endpoints.assignable(s));
  const { act, busy } = useAct(res.reload);
  const assignId = useFieldId("assignee");
  const [proposing, setProposing] = useState(false);
  const canPropose = can(user?.role, "propose_action");
  const me = user ? { id: user.id, role: user.role } : null;

  // Follow the incident as correlation adds alerts or another analyst works it; at most once a second.
  const last = useRef(0);
  const nudge = () => {
    const now = Date.now();
    if (now - last.current < 1000) return;
    last.current = now;
    res.reload();
  };
  useLiveMessage("incident.updated", (m) => {
    if ((m.data as { id?: string })?.id === incidentId) nudge();
  });
  useLiveMessage("alert.created", (m) => {
    if ((m.data as { incident_id?: string })?.incident_id === incidentId) nudge();
  });
  useLiveMessage("alert.updated", (m) => {
    if ((m.data as { incident_id?: string })?.incident_id === incidentId) nudge();
  });
  useLiveMessage("action.updated", (m) => {
    if ((m.data as { incident_id?: string })?.incident_id === incidentId) nudge();
  });

  if (res.status === "loading") return <IncidentSkeleton />;
  if (res.status === "error" && !res.data) {
    return (
      <Page>
        <BackLink />
        <h1 className="mb-4 font-display text-[26px] leading-8 font-semibold tracking-[-0.015em] text-ink">{res.error.status === 404 ? "Incident not found" : "Incident unavailable"}</h1>
        <ErrorState error={res.error} onRetry={res.reload} title={res.error.status === 404 ? "There's no incident with this id" : undefined} />
      </Page>
    );
  }
  const inc = res.data as IncidentDetail;
  const status = inc.status as IncidentStatus;
  const refusal = canTriage ? null : refusalReason("triage");

  return (
    <Page>
      <BackLink />
      <header className="mb-6 flex flex-wrap items-start justify-between gap-x-8 gap-y-4">
        <div className="min-w-0 max-w-[84ch]">
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-mono text-[13px] font-semibold text-emerald">{inc.ref}</span>
            <SeverityBadge severity={inc.severity} />
            <IncidentStatusBadge status={status} />
            <OriginStamp origin={inc.origin} showLive />
          </div>
          <h1 className="mt-3 font-display text-[24px] leading-8 font-semibold tracking-[-0.02em] break-words text-ink sm:text-[28px] sm:leading-9">
            {inc.title}
          </h1>
          <p className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-ink-3">
            <span>
              Opened by {inc.created_by === "correlation" ? "correlation" : "an analyst"} {formatRelative(inc.created_at)}
            </span>
            <span>Updated {formatRelative(inc.updated_at)}</span>
            <span className="inline-flex items-center gap-2">
              Risk <RiskScore score={inc.risk_score} />
            </span>
            {inc.origin !== "live" ? <span>Every alert in it is {ORIGIN_LABEL[inc.origin].toLowerCase()}: an incident never mixes origins.</span> : null}
          </p>
        </div>
        <div className="flex flex-wrap items-start gap-3">
          <CreateIncidentReportButton incidentId={inc.id} />
          <StatusMenu
            current={status}
            currentLabel={INCIDENT_STATUS_LABEL[status]}
            options={incidentTransitions(status).map((s) => ({
              value: s,
              label: s === "investigating" && (status === "resolved" || status === "closed") ? "Reopen as investigating" : INCIDENT_STATUS_LABEL[s],
              hint: STATUS_HINT[s],
            }))}
            busy={busy === "status"}
            disabledReason={refusal}
            onPick={(to) =>
              act("status", () => endpoints.patchIncident(inc.id, { status: to }), {
                title: `${inc.ref} is now ${INCIDENT_STATUS_LABEL[to].toLowerCase()}`,
              })
            }
          />
          {canTriage ? (
            <div className="flex flex-col gap-1">
              <label htmlFor={assignId} className="sr-only">
                Assignee
              </label>
              <Select
                id={assignId}
                className="h-9.5 w-48"
                value={inc.assignee?.id ?? ""}
                disabled={busy === "assign" || people.status !== "ok"}
                onChange={(e) => {
                  const v = e.target.value || null;
                  const who = people.data?.items.find((p) => p.id === v);
                  void act("assign", () => endpoints.patchIncident(inc.id, { assignee_id: v }), {
                    title: who ? `Assigned to ${who.name}` : "Unassigned",
                  });
                }}
              >
                <option value="">Unassigned</option>
                {(people.data?.items ?? (inc.assignee ? [inc.assignee] : [])).map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </Select>
            </div>
          ) : (
            <p className="text-[13px] text-ink-3">Assignee: {inc.assignee?.name ?? "nobody"}</p>
          )}
        </div>
      </header>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
        <div className="min-w-0 space-y-5">
          <Panel aria-labelledby="summary-title">
            <PanelHeader
              id="summary-title"
              title="What happened"
              meta={<Exhibit mark="CASE" source={`Generated from a template ${formatRelative(inc.summary.generated_at)}`} />}
            />
            <PanelBody className="space-y-4">
              <p className="max-w-[78ch] text-[15px] leading-7 break-words text-ink">{inc.summary.text}</p>
              <div className="rounded-md border border-line bg-sunken px-4 py-3">
                <h3 className="flex items-center gap-2 text-[13px] font-medium text-ink-2">
                  <Link2 className="size-3.5 text-cyan" aria-hidden />
                  Why these alerts are one incident
                </h3>
                {inc.correlation ? (
                  <>
                    <p className="mt-1 text-[13.5px] leading-6 text-ink">{inc.correlation.reason}.</p>
                    <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Shared entities">
                      {inc.correlation.keys.map((k) => (
                        <li key={k} className="rounded-sm border border-[oklch(0.82_0.12_212/0.3)] bg-[oklch(0.82_0.12_212/0.07)] px-2 py-0.5 font-mono text-[12px] text-cyan">
                          {k.replace(/^ip:/, "")}
                        </li>
                      ))}
                    </ul>
                  </>
                ) : (
                  <p className="mt-1 text-[13.5px] leading-6 text-ink-2">An analyst grouped them by hand, so there is no correlation rule behind it.</p>
                )}
              </div>
            </PanelBody>
          </Panel>

          <ChartFrame
            id="progression-title"
            title="Attack progression"
            description="Each alert from first to last seen, in event time. Open one to see its evidence."
            chart={<AttackProgression alerts={inc.alerts} />}
            table={<ProgressionTable alerts={inc.alerts} />}
          />

          <Panel aria-labelledby="inc-actions-title">
            <PanelHeader
              id="inc-actions-title"
              title="Response actions"
              meta={<Count n={inc.actions.length} />}
              description="DECTOVAR executes nothing. A person carries out each action outside it; this records the proposal, the approval and who did it."
              actions={
                canPropose ? (
                  <Button size="sm" variant={proposing ? "quiet" : "secondary"} aria-expanded={proposing} onClick={() => setProposing((v) => !v)}>
                    {proposing ? "Close the form" : "Propose action"}
                  </Button>
                ) : null
              }
            />
            <PanelBody className="space-y-3">
              {proposing ? (
                <div className="rounded-md border border-line-strong bg-raised p-4">
                  <ProposeActionForm
                    incidentId={inc.id}
                    draft={{ target: inc.src_ips[0] ?? "" }}
                    onDone={() => {
                      setProposing(false);
                      res.reload();
                    }}
                  />
                </div>
              ) : null}
              {inc.actions.length === 0 ? (
                <p className="text-[13px] text-ink-3">
                  No actions proposed yet.{canPropose ? " Open an alert for the rule's recommendations, or propose one here." : ""}
                </p>
              ) : (
                <ul className="space-y-3">
                  {inc.actions.map((x) => (
                    <li key={x.id}>
                      <ActionCard action={x} me={me} onChanged={res.reload} showIncident={false} />
                    </li>
                  ))}
                </ul>
              )}
            </PanelBody>
          </Panel>

          <Panel aria-labelledby="log-title">
            <PanelHeader id="log-title" title="Investigation log" description="Alerts, status changes, assignments, notes and actions, oldest first." />
            <PanelBody className="space-y-6">
              <InvestigationLog entries={inc.timeline} />
              <div className="border-t border-line pt-5">
                <NoteForm
                  disabledReason={canTriage ? null : `${refusal} Viewers can read the log but not add to it.`}
                  onSubmit={async (body) => {
                    await endpoints.incidentNote(inc.id, body);
                    res.reload();
                  }}
                />
              </div>
            </PanelBody>
          </Panel>
        </div>

        <aside className="min-w-0 space-y-5" aria-label="Details">
          <Panel aria-labelledby="inc-alerts-title">
            <PanelHeader id="inc-alerts-title" title="Alerts" meta={<Count n={inc.alerts.length} />} />
            <ul className="divide-y divide-line border-t border-line">
              {inc.alerts.map((a) => (
                <li key={a.id}>
                  <Link href={`/alerts/${a.id}`} className="group flex items-start gap-3 px-5 py-3 transition-colors hover:bg-[oklch(1_0_0/0.03)]">
                    <SeverityGlyph severity={a.severity} className="mt-1" />
                    <span className="min-w-0 flex-1">
                      <span className="block text-[13.5px] leading-5 break-words text-ink group-hover:text-cyan">{a.title}</span>
                      <span className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12px] text-ink-3">
                        <span className="font-mono">{alertSource(a)}</span>
                        <AlertStatusBadge status={a.status} className="h-5 text-[11px]" />
                      </span>
                    </span>
                    <RiskScore score={a.risk_score} className="mt-0.5" />
                  </Link>
                </li>
              ))}
            </ul>
          </Panel>

          <Panel aria-labelledby="inc-assets-title">
            <PanelHeader id="inc-assets-title" title="Affected assets" meta={<Count n={inc.assets.length} />} />
            <PanelBody>
              {inc.assets.length === 0 ? (
                <p className="text-[13px] text-ink-3">No internal host is involved.</p>
              ) : (
                <ul className="space-y-2.5">
                  {inc.assets.map((s) => (
                    <li key={s.id} className="flex items-start gap-3 rounded-md border border-line bg-sunken px-3.5 py-3">
                      <Server className="mt-0.5 size-4 shrink-0 text-ink-3" aria-hidden />
                      <span className="min-w-0 flex-1">
                        <span className="block font-mono text-[13px] text-ink">{s.ip}</span>
                        <span className="mt-0.5 block text-[12px] text-ink-3">
                          {s.hostname ?? "No hostname"} · {KIND_LABEL[s.kind] ?? s.kind} · criticality {s.criticality} of 5 · {formatInt(s.open_alerts)} open{" "}
                          {s.open_alerts === 1 ? "alert" : "alerts"}
                        </span>
                      </span>
                      <RiskScore score={s.risk_score} />
                    </li>
                  ))}
                </ul>
              )}
            </PanelBody>
          </Panel>

          <Panel aria-labelledby="related-title">
            <PanelHeader id="related-title" title="Related incidents" description="Other incidents that share an address with this one." />
            <PanelBody>
              {related.status === "loading" ? (
                <SkeletonRows rows={2} />
              ) : related.status === "error" ? (
                <ErrorState error={related.error} onRetry={related.reload} />
              ) : related.data.items.length === 0 ? (
                <p className="text-[13px] text-ink-3">None share an address with this incident.</p>
              ) : (
                <ul className="space-y-2.5">
                  {related.data.items.map(({ incident: r, reason }) => (
                    <li key={r.id}>
                      <Link
                        href={`/incidents/${r.id}`}
                        className="group block rounded-md border border-line bg-sunken px-3.5 py-3 transition-colors hover:border-line-strong"
                      >
                        <span className="flex items-center gap-2">
                          <span className="font-mono text-[12.5px] font-semibold text-emerald">{r.ref}</span>
                          <SeverityGlyph severity={r.severity} />
                          <IncidentStatusBadge status={r.status} className="h-5 text-[11px]" />
                          <OriginStamp origin={r.origin} size="xs" />
                          <ArrowUpRight className="ml-auto size-3.5 text-ink-3 group-hover:text-ink" aria-hidden />
                        </span>
                        <span className="mt-1 block text-[13px] leading-5 break-words text-ink">{r.title}</span>
                        <span className="mt-1 block text-[12px] text-ink-3">Related because it {reason}.</span>
                      </Link>
                    </li>
                  ))}
                </ul>
              )}
            </PanelBody>
          </Panel>


          <p className="px-1 text-[12px] leading-5 text-ink-3">
            Created {formatDateTime(inc.created_at)}
            {inc.resolved_at ? `, resolved ${formatDateTime(inc.resolved_at)}` : ""}.{inc.run_id ? ` Run ${inc.run_id.slice(0, 8)}.` : ""}
          </p>
        </aside>
      </div>
    </Page>
  );
}

function Count({ n }: { n: number }): ReactNode {
  return <span className="rounded-sm bg-[oklch(1_0_0/0.06)] px-1.5 font-mono text-[12px] text-ink-2 tabular-nums">{formatInt(n)}</span>;
}

function BackLink() {
  return (
    <Link href="/incidents" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-ink-3 hover:text-ink">
      <ArrowLeft className="size-3.5" aria-hidden />
      All incidents
    </Link>
  );
}

function IncidentSkeleton() {
  return (
    <Page>
      <BackLink />
      <Skeleton className="h-6 w-56" />
      <Skeleton className="mt-3 h-9 w-[55%]" />
      <div className="mt-6 grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_400px]">
        <Panel className="p-5">
          <SkeletonRows rows={6} />
        </Panel>
        <Panel className="p-5">
          <SkeletonRows rows={4} />
        </Panel>
      </div>
    </Page>
  );
}
