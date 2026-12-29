"use client";

import { ArrowLeft, ArrowUpRight, FolderPlus, FolderSearch, ShieldAlert } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { alertSource, engineDecision } from "@/components/live/alert-feed";
import { ObservationTable, RiskBreakdown } from "@/components/evidence/observations";
import { NoteForm, NoteList } from "@/components/incidents/notes";
import { AlertStatusBadge, IncidentStatusBadge, StatusMenu } from "@/components/incidents/status";
import { useAct } from "@/components/incidents/use-act";
import { Page } from "@/components/shell/page";
import { ProposeActionForm } from "@/components/response/actions";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Exhibit } from "@/components/ui/exhibit";
import { OriginBand, OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { RiskScore, SeverityBadge } from "@/components/ui/severity";
import { Skeleton, SkeletonRows } from "@/components/ui/skeleton";
import { ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { AlertDetail } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { cn } from "@/lib/cn";
import { ALERT_STATUS_LABEL, alertTransitions, MODULE_INFO, type AlertStatus } from "@/lib/domain";
import { formatConfidence, formatDateTime, formatEndpoint, formatInt, formatMeasure, formatPercent } from "@/lib/format";
import { can, refusalReason } from "@/lib/roles";
import { useSession } from "@/lib/session";
import { useLiveMessage } from "@/lib/ws/provider";

const STATUS_HINT: Partial<Record<AlertStatus, string>> = {
  acknowledged: "You've seen it and are looking into it",
  resolved: "Dealt with; further activity opens a new alert",
  false_positive: "Not malicious; counts toward the rule's false-positive rate",
  open: "Reopen for triage",
};

export function AlertScreen({ alertId }: { alertId: string }) {
  const { user } = useSession();
  const res = useResource(`alert:${alertId}`, (s) => endpoints.alert(alertId, s));
  const incidentId = res.data?.incident_id ?? null;
  const incident = useResource(incidentId ? `alert-incident:${incidentId}` : null, (s) => endpoints.incident(incidentId as string, s));
  const { act, busy } = useAct(() => {
    res.reload();
    incident.reload();
  });

  useLiveMessage("alert.updated", (m) => {
    if ((m.data as { id?: string })?.id === alertId) res.reload();
  });

  const canTriage = can(user?.role, "triage");
  const canPropose = can(user?.role, "propose_action");
  const [proposal, setProposal] = useState<AlertDetail["recommendations"][number] | null>(null);
  const refusal = canTriage ? null : refusalReason("triage");

  if (res.status === "loading") return <AlertSkeleton />;
  if (res.status === "error" && !res.data) {
    return (
      <Page>
        <BackLink />
        <h1 className="mb-4 font-display text-[26px] leading-8 font-semibold tracking-[-0.015em] text-ink">{res.error.status === 404 ? "Alert not found" : "Alert unavailable"}</h1>
        <ErrorState
          error={res.error}
          onRetry={res.reload}
          title={res.error.status === 404 ? "There's no alert with this id" : undefined}
        />
      </Page>
    );
  }
  const a = res.data as AlertDetail;
  const mod = MODULE_INFO.find((m) => m.id === a.module);
  const status = a.status as AlertStatus;
  const ev = a.evidence;

  return (
    <Page>
      <BackLink />
      <header className="mb-6 flex flex-col gap-4">
        <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-4">
          <div className="min-w-0 max-w-[80ch]">
            <div className="flex flex-wrap items-center gap-2">
              <SeverityBadge severity={a.severity} />
              <AlertStatusBadge status={status} />
              <OriginStamp origin={a.origin} showLive />
            </div>
            <h1 className="mt-3 font-display text-[24px] leading-8 font-semibold tracking-[-0.02em] break-words text-ink sm:text-[26px]">
              {a.title}
            </h1>
            <p className="mt-1.5 text-[14px] leading-6 break-words text-ink-2">{a.description}</p>
          </div>
          <div className="flex flex-wrap items-start gap-2">
            <StatusMenu
              current={status}
              currentLabel={ALERT_STATUS_LABEL[status]}
              options={alertTransitions(status).map((s) => ({ value: s, label: ALERT_STATUS_LABEL[s], hint: STATUS_HINT[s] }))}
              busy={busy === "status"}
              disabledReason={refusal}
              onPick={(to) =>
                act("status", () => endpoints.setAlertStatus(a.id, to), {
                  title: `Alert marked ${ALERT_STATUS_LABEL[to].toLowerCase()}`,
                })
              }
            />
            {status !== "escalated" && status !== "resolved" && status !== "false_positive" && canTriage ? (
              <Button
                variant={a.incident_id ? "secondary" : "primary"}
                loading={busy === "escalate"}
                icon={<FolderPlus className="size-4" aria-hidden />}
                title={a.incident_id ? "Mark it escalated into the incident it is already part of" : "Open an incident from this alert"}
                onClick={() =>
                  act("escalate", () => endpoints.escalate(a.id, a.incident_id), (inc) => ({
                    title: `Escalated to ${inc.ref}`,
                    body: inc.title,
                  }))
                }
              >
                Escalate to incident
              </Button>
            ) : null}
          </div>
        </div>
        <OriginBand counts={{ live: 0, replay: 0, simulation: 0, [a.origin]: a.event_count }} />
      </header>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <div className="min-w-0 space-y-5">
          <Panel aria-labelledby="evidence-title">
            <PanelHeader
              id="evidence-title"
              title="Evidence"
              description="What the rule measured, against the threshold that applied."
              meta={<Exhibit mark="EXHIBIT A" source={`${mod?.name ?? a.module.toUpperCase()} · ${a.rule_id}`} />}
            />
            <PanelBody className="space-y-5">
              <p className="text-[15px] leading-6 break-words text-ink">{ev.summary}</p>
              <ObservationTable observations={ev.observations} />
              {ev.sources && ev.sources.length > 0 ? (
                <div>
                  <h3 className="text-[13px] font-medium text-ink-2">
                    Sources <span className="font-normal text-ink-3">({formatInt(ev.sources.length)}, so no single source is named on the alert)</span>
                  </h3>
                  <ul className="mt-2 flex flex-wrap gap-1.5" aria-label="Source addresses">
                    {ev.sources.slice(0, 60).map((ip) => (
                      <li key={ip} className="rounded-sm border border-line bg-sunken px-2 py-0.5 font-mono text-[12px] text-ink-2">
                        {ip}
                      </li>
                    ))}
                    {ev.sources.length > 60 ? <li className="px-1 text-[12px] text-ink-3">and {ev.sources.length - 60} more</li> : null}
                  </ul>
                </div>
              ) : null}
              {ev.features && ev.features.length > 0 ? <FeatureTable features={ev.features} /> : null}
              <p className="text-[12.5px] text-ink-3">
                Stored with the alert: {formatInt(ev.sample_flow_ids.length)} sample flows and {formatInt(ev.sample_auth_event_ids.length)} sample
                authentication events, of {formatInt(a.event_count)} matching events in total.
              </p>
            </PanelBody>
          </Panel>

          <Panel aria-labelledby="recs-title">
            <PanelHeader
              id="recs-title"
              title="Recommendations"
              description="Suggested by the rule. DECTOVAR executes nothing: a person carries these out and records it under Response."
            />
            <PanelBody>
              {a.recommendations.length === 0 ? (
                <p className="text-[13px] text-ink-3">This rule offers no recommendations.</p>
              ) : (
                <ol className="space-y-3">
                  {a.recommendations.map((r) => (
                    <li key={r.id} className="rounded-md border border-line bg-sunken px-4 py-3">
                      <p className="flex flex-wrap items-center gap-2 text-[14px] font-medium text-ink">
                        {r.title}
                        {r.disruptive ? (
                          <span className="inline-flex h-5 items-center gap-1 rounded-sm border border-[oklch(0.72_0.18_45/0.45)] px-1.5 text-[11px] font-semibold text-sev-high">
                            <ShieldAlert className="size-3" aria-hidden />
                            Disruptive: needs admin approval
                          </span>
                        ) : null}
                      </p>
                      <p className="mt-1 text-[13px] leading-5 text-ink-2">{r.rationale}</p>
                      {a.incident_id && canPropose ? (
                        <Button size="sm" variant="quiet" className="mt-2.5" onClick={() => setProposal(r)}>
                          Propose as action
                        </Button>
                      ) : null}
                    </li>
                  ))}
                </ol>
              )}
            </PanelBody>
          </Panel>

          <Panel aria-labelledby="alert-notes-title">
            <PanelHeader id="alert-notes-title" title="Notes" />
            <PanelBody className="space-y-4">
              <NoteList notes={a.notes} />
              <NoteForm
                disabledReason={canTriage ? null : `${refusal} Viewers can read notes but not add them.`}
                onSubmit={async (body) => {
                  await endpoints.alertNote(a.id, body);
                  res.reload();
                }}
              />
            </PanelBody>
          </Panel>
        </div>

        <aside className="min-w-0 space-y-5" aria-label="Details">
          <Panel aria-labelledby="risk-title">
            <PanelHeader id="risk-title" title="Severity and risk" description="The score is the sum of the reasons below." />
            <PanelBody>
              <div className="flex items-end justify-between gap-4">
                <p className="font-display text-[40px] leading-none font-semibold text-ink tabular-nums">
                  {Math.round(a.risk_score)}
                  <span className="ml-1 text-[15px] font-normal text-ink-3">/100</span>
                </p>
                <div className="flex flex-col items-end gap-1.5">
                  <SeverityBadge severity={a.severity} />
                  <span className="text-[12px] text-ink-3">Confidence {formatConfidence(a.confidence)}</span>
                </div>
              </div>
              <RiskBreakdown className="mt-5" factors={ev.risk_factors} score={a.risk_score} />
            </PanelBody>
          </Panel>

          <Panel aria-labelledby="linked-title">
            <PanelHeader id="linked-title" title="Incident" />
            <PanelBody>
              {a.incident_id ? (
                incident.data ? (
                  <Link
                    href={`/incidents/${a.incident_id}`}
                    className="group block rounded-md border border-line-strong bg-raised px-4 py-3.5 transition-colors hover:border-[oklch(0.76_0.15_162/0.5)]"
                  >
                    <span className="flex items-center justify-between gap-2">
                      <span className="font-mono text-[12.5px] font-semibold text-emerald">{incident.data.ref}</span>
                      <ArrowUpRight className="size-4 text-ink-3 transition-transform group-hover:translate-x-0.5 group-hover:-translate-y-0.5" aria-hidden />
                    </span>
                    <span className="mt-1 block text-[14px] leading-5 font-medium break-words text-ink">{incident.data.title}</span>
                    <span className="mt-2.5 flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={incident.data.severity} />
                      <IncidentStatusBadge status={incident.data.status} />
                      <span className="text-[12px] text-ink-3">
                        {formatInt(incident.data.alert_count)} {incident.data.alert_count === 1 ? "alert" : "alerts"}
                      </span>
                    </span>
                    {incident.data.correlation ? (
                      <span className="mt-2.5 block text-[12.5px] leading-5 text-ink-2">Linked because: {incident.data.correlation.reason}.</span>
                    ) : null}
                  </Link>
                ) : incident.status === "error" ? (
                  <ErrorState error={incident.error} onRetry={incident.reload} />
                ) : (
                  <Skeleton className="h-28" />
                )
              ) : (
                <div className="flex flex-col items-start gap-2 text-[13px] text-ink-2">
                  <FolderSearch className="size-5 text-ink-3" aria-hidden />
                  Not part of an incident. Correlation links it when a related alert arrives, or you can escalate it now.
                </div>
              )}
            </PanelBody>
          </Panel>

          <Panel aria-labelledby="facts-title">
            <PanelHeader id="facts-title" title="Facts" />
            <PanelBody>
              <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-2 text-[13px]">
                <Fact label="Source">{alertSource(a)}</Fact>
                <Fact label="Destination">{a.dst_ip ? formatEndpoint(a.dst_ip, a.dst_port) : "Many destinations"}</Fact>
                <Fact label="Rule">{a.rule_id}</Fact>
                {a.mitre ? (
                  <Fact label="MITRE ATT&CK">
                    {a.mitre.technique_id} {a.mitre.technique} <span className="text-ink-3">({a.mitre.tactic})</span>
                  </Fact>
                ) : null}
                <Fact label="First seen" mono>
                  {formatDateTime(a.first_seen)}
                </Fact>
                <Fact label="Last seen" mono>
                  {formatDateTime(a.last_seen)}
                </Fact>
                <Fact label="Raised" mono>
                  {formatDateTime(a.created_at)}
                </Fact>
                <Fact label="Events" mono>
                  {formatInt(a.event_count)}
                </Fact>
                <Fact label="Engine decision" mono>
                  <span title="The engine's decision time only. Storage and delivery are not included.">{engineDecision(a.detection_latency_ms)}</span>
                </Fact>
                {a.run_id ? (
                  <Fact label="Run" mono>
                    <span title={a.run_id}>{a.run_id.slice(0, 8)}</span>
                  </Fact>
                ) : null}
                <Fact label="Risk">
                  <RiskScore score={a.risk_score} />
                </Fact>
              </dl>
            </PanelBody>
          </Panel>
        </aside>
      </div>
      <Dialog
        open={proposal !== null}
        onClose={() => setProposal(null)}
        title={`Propose an action on ${incident.data?.ref ?? "the incident"}`}
        description="It goes to an admin for approval. DECTOVAR executes nothing; a person carries it out and records it."
      >
        {proposal && a.incident_id ? (
          <ProposeActionForm
            key={proposal.id}
            incidentId={a.incident_id}
            draft={{
              title: proposal.title,
              rationale: proposal.rationale,
              disruptive: proposal.disruptive,
              target: (proposal.disruptive ? a.src_ip : a.dst_ip) ?? a.src_ip ?? "",
            }}
            onDone={() => {
              setProposal(null);
              incident.reload();
            }}
          />
        ) : null}
      </Dialog>
    </Page>
  );
}

function Fact({ label, children, mono }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <>
      <dt className="text-ink-3">{label}</dt>
      <dd className={cn("min-w-0 break-words text-ink", mono && "font-mono text-[12.5px] tabular-nums")}>{children}</dd>
    </>
  );
}

function FeatureTable({ features }: { features: NonNullable<AlertDetail["evidence"]["features"]> }) {
  const max = Math.max(1e-9, ...features.map((f) => Math.abs(f.contribution)));
  const rows = [...features].sort((x, y) => Math.abs(y.contribution) - Math.abs(x.contribution));
  // v1.7: contributions are shares of the distance; show them as percentages when they are.
  const shares = features.every((f) => f.contribution >= 0 && f.contribution <= 1.0001);
  return (
    <div>
      <h3 className="text-[13px] font-medium text-ink-2">Distance from normal traffic, by feature</h3>
      <p className="mt-0.5 max-w-[72ch] text-[12.5px] leading-5 text-ink-3">
        Each feature&apos;s share of this flow&apos;s distance from normal traffic, measured in interquartile ranges from the training median.
        A reading aid for the Isolation Forest&apos;s score, not the model&apos;s own reasoning.
      </p>
      <table className="mt-2 w-full border-collapse text-[13px]">
        <caption className="sr-only">Feature values, training medians and each feature&apos;s share of the distance from normal traffic</caption>
        <thead>
          <tr className="text-left text-[12px] text-ink-3">
            <th scope="col" className="pb-2 font-medium">Feature</th>
            <th scope="col" className="pb-2 pl-4 text-right font-medium">Value</th>
            <th scope="col" className="pb-2 pl-4 text-right font-medium">Training median</th>
            <th scope="col" className="w-[30%] pb-2 pl-5 font-medium">Share of distance</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((f) => (
            <tr key={f.name} className="border-t border-line">
              <th scope="row" className="py-2 pr-3 text-left font-mono text-[12.5px] font-normal text-ink-2">
                {f.name}
              </th>
              <td className="py-2 pl-4 text-right font-mono tabular-nums text-ink">{formatMeasure(f.value, null)}</td>
              <td className="py-2 pl-4 text-right font-mono tabular-nums text-ink-3">{formatMeasure(f.baseline_median, null)}</td>
              <td className="py-2 pl-5">
                <span className="flex items-center gap-2">
                  <span className="relative h-2 flex-1 rounded-full bg-[oklch(1_0_0/0.06)]" aria-hidden>
                    <span className="absolute inset-y-0 left-0 rounded-full bg-cyan" style={{ width: `${(Math.abs(f.contribution) / max) * 100}%` }} />
                  </span>
                  <span className="w-12 text-right font-mono text-[12px] tabular-nums text-ink">{shares ? formatPercent(f.contribution, 0) : f.contribution.toFixed(2)}</span>
                </span>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function BackLink() {
  return (
    <Link href="/incidents" className="mb-4 inline-flex items-center gap-1.5 text-[13px] text-ink-3 hover:text-ink">
      <ArrowLeft className="size-3.5" aria-hidden />
      Incident Investigation
    </Link>
  );
}

function AlertSkeleton() {
  return (
    <Page>
      <BackLink />
      <Skeleton className="h-6 w-48" />
      <Skeleton className="mt-3 h-8 w-[60%]" />
      <div className="mt-6 grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_380px]">
        <Panel className="p-5">
          <SkeletonRows rows={6} />
        </Panel>
        <Panel className="p-5">
          <SkeletonRows rows={5} />
        </Panel>
      </div>
    </Page>
  );
}
