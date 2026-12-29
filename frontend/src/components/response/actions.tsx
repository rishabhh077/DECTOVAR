"use client";

import { Check, CircleDashed, Hand, ShieldAlert, ShieldCheck, UserCheck, X } from "lucide-react";
import Link from "next/link";
import { useState, type FormEvent } from "react";
import { useAct } from "@/components/incidents/use-act";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Textarea, useFieldId } from "@/components/ui/field";
import { OriginStamp } from "@/components/ui/origin";
import { useToast } from "@/components/ui/toast";
import { toProblem } from "@/lib/api/client";
import { endpoints } from "@/lib/api/endpoints";
import type { ResponseAction } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { ACTION_STATUS_LABEL, type Role } from "@/lib/domain";
import { formatDateTime, formatRelative } from "@/lib/format";
import { can } from "@/lib/roles";

export const EXECUTES_NOTHING =
  "DECTOVAR executes nothing. It records what was proposed, who approved it and who carried it out; a person does the work outside DECTOVAR.";

export interface Me {
  id: string;
  role: Role;
}

/**
 * Who may do what to an action, from the contract: an admin decides a proposed action, but
 * a disruptive one cannot be approved by the person who proposed it. Analysts and admins
 * record completion of an approved one. Pure, so the rules are tested apart from the UI.
 */
export function actionRights(a: Pick<ResponseAction, "status" | "disruptive" | "requested_by">, me: Me | null) {
  const admin = can(me?.role, "approve_action");
  const proposed = a.status === "proposed";
  const ownDisruptive = Boolean(a.disruptive && me && a.requested_by?.id === me.id);
  let approveBlocked: string | null = null;
  if (proposed) {
    if (!admin) approveBlocked = "Only an admin can approve or reject an action.";
    else if (ownDisruptive)
      approveBlocked = "You proposed this disruptive action, so a different admin must approve it. Anything that could interrupt service needs two people.";
  }
  return {
    canApprove: proposed && admin && !ownDisruptive,
    canReject: proposed && admin,
    approveBlocked,
    canComplete: a.status === "approved" && can(me?.role, "complete_action"),
  };
}

const STATUS_TONE: Record<ResponseAction["status"], string> = {
  proposed: "text-sev-medium border-[oklch(0.8_0.15_72/0.4)]",
  approved: "text-cyan border-[oklch(0.82_0.12_212/0.4)]",
  rejected: "text-ink-3 border-line-strong",
  completed: "text-emerald border-[oklch(0.76_0.15_162/0.45)]",
};
const STATUS_ICON = { proposed: Hand, approved: UserCheck, rejected: X, completed: Check } as const;

export function ActionStatusBadge({ status }: { status: ResponseAction["status"] }) {
  const Icon = STATUS_ICON[status];
  return (
    <span className={cn("inline-flex h-6 shrink-0 items-center gap-1.5 rounded-sm border bg-sunken px-2 text-xs font-medium whitespace-nowrap", STATUS_TONE[status])}>
      <Icon className="size-3.5" aria-hidden />
      {ACTION_STATUS_LABEL[status]}
    </span>
  );
}

/** Proposed → decided → carried out, each step with its person and time when it happened. */
function Lifecycle({ a }: { a: ResponseAction }) {
  const steps: { label: string; who: string | null; when: string | null; done: boolean; tone: string }[] = [
    { label: "Proposed", who: a.requested_by?.name ?? null, when: a.created_at, done: true, tone: "bg-sev-medium" },
    {
      label: a.status === "rejected" ? "Rejected" : "Approved",
      who: a.decided_by?.name ?? null,
      when: a.decided_at,
      done: Boolean(a.decided_at),
      tone: a.status === "rejected" ? "bg-ink-3" : "bg-cyan",
    },
  ];
  if (a.status !== "rejected") steps.push({ label: "Carried out by a person", who: null, when: a.completed_at, done: Boolean(a.completed_at), tone: "bg-emerald" });
  return (
    <ol className="grid grid-cols-1 gap-2 sm:grid-cols-3" aria-label="Action history">
      {steps.map((s) => (
        <li key={s.label} className="flex items-start gap-2.5">
          {s.done ? (
            <span className={cn("mt-1.5 size-2 shrink-0 rounded-full", s.tone)} aria-hidden />
          ) : (
            <CircleDashed className="mt-0.5 size-3.5 shrink-0 text-ink-3" aria-hidden />
          )}
          <span className="min-w-0 text-[12.5px] leading-5">
            <span className={s.done ? "text-ink" : "text-ink-3"}>{s.label}</span>
            {s.done ? (
              <span className="block text-ink-3" title={s.when ? formatDateTime(s.when) : undefined}>
                {s.who ? `${s.who}, ` : ""}
                {formatRelative(s.when)}
              </span>
            ) : (
              <span className="block text-ink-3">Not yet</span>
            )}
          </span>
        </li>
      ))}
    </ol>
  );
}

export function ActionCard({ action: a, me, onChanged, showIncident = true }: { action: ResponseAction; me: Me | null; onChanged: () => void; showIncident?: boolean }) {
  const r = actionRights(a, me);
  const { act, busy } = useAct(onChanged);
  const [dialog, setDialog] = useState<null | "approve" | "reject" | "complete">(null);
  const [note, setNote] = useState("");
  const noteId = useFieldId("decision-note");

  async function confirm() {
    const n = note.trim() || undefined;
    const d = dialog;
    setDialog(null);
    setNote("");
    if (d === "complete") await act("complete", () => endpoints.completeAction(a.id, n), { title: "Recorded as carried out", body: a.title });
    else if (d) await act("decide", () => endpoints.decideAction(a.id, d, n), { title: d === "approve" ? "Action approved" : "Action rejected", body: a.title });
  }

  return (
    <article className="rounded-md border border-line bg-sunken" aria-labelledby={`action-${a.id}`}>
      <div className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2 px-4 pt-3.5">
        <div className="min-w-0">
          <h3 id={`action-${a.id}`} className="text-[14.5px] leading-5 font-medium break-words text-ink">
            {a.title}
          </h3>
          <p className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-1 text-[12.5px] text-ink-3">
            {showIncident ? (
              <Link href={`/incidents/${a.incident_id}`} className="font-mono font-semibold text-emerald hover:underline">
                {a.incident_ref}
              </Link>
            ) : null}
            {a.target ? (
              <span>
                Target <span className="font-mono text-ink-2">{a.target}</span>
              </span>
            ) : null}
            <span>Carried out manually</span>
          </p>
        </div>
        <span className="flex flex-wrap items-center gap-2">
          <OriginStamp origin={a.origin} />
          {a.disruptive ? (
            <span className="inline-flex h-6 items-center gap-1 rounded-sm border border-[oklch(0.72_0.18_45/0.45)] px-2 text-xs font-semibold text-sev-high">
              <ShieldAlert className="size-3.5" aria-hidden />
              Disruptive
            </span>
          ) : (
            <span className="inline-flex h-6 items-center gap-1 rounded-sm border border-line-strong px-2 text-xs text-ink-2">
              <ShieldCheck className="size-3.5" aria-hidden />
              Non-disruptive
            </span>
          )}
          <ActionStatusBadge status={a.status} />
        </span>
      </div>
      <p className="mt-2 px-4 text-[13px] leading-5 break-words whitespace-pre-wrap text-ink-2">{a.rationale}</p>
      {a.decision_note ? (
        <p className="mt-2 px-4 text-[12.5px] leading-5 break-words text-ink-3">
          Decision note from {a.decided_by?.name ?? "the approver"}: <span className="text-ink-2">{a.decision_note}</span>
        </p>
      ) : null}
      <div className="mt-3 border-t border-line px-4 py-3">
        <Lifecycle a={a} />
      </div>
      {a.status === "proposed" || a.status === "approved" ? (
        <div className="flex flex-wrap items-center gap-2 border-t border-line px-4 py-3">
          {a.status === "proposed" ? (
            <>
              {r.canApprove ? (
                <Button size="sm" variant="primary" loading={busy === "decide"} icon={<Check className="size-4" aria-hidden />} onClick={() => setDialog("approve")}>
                  Approve
                </Button>
              ) : null}
              {r.canReject ? (
                <Button size="sm" variant="quiet" loading={busy === "decide"} icon={<X className="size-4" aria-hidden />} onClick={() => setDialog("reject")}>
                  Reject
                </Button>
              ) : null}
              {r.approveBlocked ? <p className="text-[12.5px] leading-5 text-ink-3">{r.approveBlocked}</p> : null}
            </>
          ) : r.canComplete ? (
            <>
              <Button size="sm" variant="secondary" loading={busy === "complete"} icon={<UserCheck className="size-4" aria-hidden />} onClick={() => setDialog("complete")}>
                Mark as carried out
              </Button>
              <p className="text-[12.5px] text-ink-3">Do it outside DECTOVAR first. This only records that it happened.</p>
            </>
          ) : (
            <p className="text-[12.5px] text-ink-3">Approved. An analyst or admin records it once a person has carried it out.</p>
          )}
        </div>
      ) : null}

      <Dialog
        open={dialog !== null}
        onClose={() => setDialog(null)}
        title={dialog === "approve" ? "Approve this action?" : dialog === "reject" ? "Reject this action?" : "Record it as carried out?"}
        description={
          dialog === "complete"
            ? "DECTOVAR executes nothing. Confirm that you or a colleague has done this outside DECTOVAR; the incident log will say so, with your name."
            : dialog === "approve"
              ? `Approving lets someone carry out "${a.title}". DECTOVAR will not do it itself.${a.disruptive ? " It is disruptive, so check the target first." : ""}`
              : `"${a.title}" will not be carried out. The reason goes in the incident log.`
        }
        footer={
          <>
            <Button variant="quiet" onClick={() => setDialog(null)}>
              Cancel
            </Button>
            <Button variant={dialog === "reject" ? "danger" : "primary"} onClick={() => void confirm()}>
              {dialog === "approve" ? "Approve action" : dialog === "reject" ? "Reject action" : "Record as carried out"}
            </Button>
          </>
        }
      >
        <Field label={dialog === "complete" ? "What was done (optional)" : "Decision note (optional)"} htmlFor={noteId}>
          <Textarea id={noteId} rows={3} maxLength={5000} value={note} onChange={(e) => setNote(e.target.value)} />
        </Field>
      </Dialog>
    </article>
  );
}

export interface ProposeDraft {
  title: string;
  rationale: string;
  target: string;
  disruptive: boolean;
}

/** "Propose action" on an incident. Recommendations can prefill it; nothing runs when it is approved. */
export function ProposeActionForm({ incidentId, draft, onDone }: { incidentId: string; draft?: Partial<ProposeDraft>; onDone: () => void }) {
  const toast = useToast();
  const ids = { title: useFieldId("pa-title"), why: useFieldId("pa-why"), target: useFieldId("pa-target"), dis: useFieldId("pa-dis") };
  const [f, setF] = useState<ProposeDraft>({ title: "", rationale: "", target: "", disruptive: false, ...draft });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!f.title.trim() || !f.rationale.trim()) {
      setError("Give the action a title and say why it is needed.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await endpoints.proposeAction(incidentId, {
        title: f.title.trim(),
        rationale: f.rationale.trim(),
        disruptive: f.disruptive,
        ...(f.target.trim() ? { target: f.target.trim() } : {}),
      });
      toast.push({ tone: "success", title: "Action proposed", body: f.disruptive ? "It waits for a second admin's approval." : "It waits for an admin's approval." });
      setF({ title: "", rationale: "", target: "", disruptive: false });
      onDone();
    } catch (err) {
      setError(toProblem(err).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <Field label="Action" htmlFor={ids.title}>
        <Input id={ids.title} value={f.title} maxLength={200} onChange={(e) => setF({ ...f, title: e.target.value })} placeholder="Block 198.51.100.66 at the perimeter" />
      </Field>
      <Field label="Why" htmlFor={ids.why}>
        <Textarea id={ids.why} rows={3} maxLength={5000} value={f.rationale} onChange={(e) => setF({ ...f, rationale: e.target.value })} />
      </Field>
      <Field label="Target (optional)" htmlFor={ids.target} hint="An address, host or account the action applies to.">
        <Input id={ids.target} value={f.target} maxLength={200} onChange={(e) => setF({ ...f, target: e.target.value })} className="font-mono" />
      </Field>
      <label htmlFor={ids.dis} className="flex cursor-pointer items-start gap-2.5 rounded-md border border-line bg-sunken px-3 py-2.5">
        <input
          id={ids.dis}
          type="checkbox"
          checked={f.disruptive}
          onChange={(e) => setF({ ...f, disruptive: e.target.checked })}
          className="mt-0.5 size-4 shrink-0 accent-[var(--dv-sev-high)]"
        />
        <span className="text-[13px] leading-5">
          <span className="font-medium text-ink">Disruptive</span>
          <span className="block text-ink-3">It could interrupt service or lock someone out. A different admin from you must approve it.</span>
        </span>
      </label>
      {error ? (
        <p role="alert" className="text-[13px] text-[oklch(0.82_0.11_22)]">
          {error}
        </p>
      ) : null}
      <Button type="submit" variant="secondary" loading={busy} icon={<Hand className="size-4" aria-hidden />}>
        Propose action
      </Button>
    </form>
  );
}
