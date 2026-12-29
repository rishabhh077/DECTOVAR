"use client";

import { FilePlus2 } from "lucide-react";
import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, useFieldId } from "@/components/ui/field";
import { Segmented } from "@/components/ui/segmented";
import { useToast } from "@/components/ui/toast";
import { toProblem } from "@/lib/api/client";
import { endpoints } from "@/lib/api/endpoints";
import type { ReportCreate } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import {
  ORIGIN_LABEL,
  ORIGINS,
  WINDOWS,
  WINDOW_LABEL,
  type Origin,
  type TimeWindow,
} from "@/lib/domain";
import { can, refusalReason } from "@/lib/roles";
import { useSession } from "@/lib/session";

/**
 * Contract v1.6: a summary takes window and origin; an incident report takes only incident_id.
 * The form sends exactly those fields, so the API never has to refuse a mixed request.
 */
export function buildReportRequest(
  kind: "summary" | "incident",
  f: {
    title: string;
    window: TimeWindow;
    origin: Origin | "all";
    incidentId: string;
  },
): ReportCreate {
  const title = f.title.trim() || undefined;
  if (kind === "incident")
    return { kind, incident_id: f.incidentId, ...(title ? { title } : {}) };
  return {
    kind,
    window: f.window,
    ...(f.origin !== "all" ? { origin: f.origin } : {}),
    ...(title ? { title } : {}),
  };
}

export function CreateReport({
  incidentId: fixedIncident,
}: {
  incidentId?: string;
}) {
  const { user } = useSession();
  const router = useRouter();
  const toast = useToast();
  const allowed = can(user?.role, "create_report");
  const [kind, setKind] = useState<"summary" | "incident">(
    fixedIncident ? "incident" : "summary",
  );
  const [win, setWin] = useState<TimeWindow>("24h");
  const [origin, setOrigin] = useState<Origin | "all">("all");
  const [incidentId, setIncidentId] = useState(fixedIncident ?? "");
  const [title, setTitle] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ids = {
    title: useFieldId("rtitle"),
    win: useFieldId("rwin"),
    origin: useFieldId("rorigin"),
    inc: useFieldId("rinc"),
  };

  // All time, any status: a report may be written about older or closed work.
  const incidents = useResource(
    kind === "incident" && !fixedIncident ? "report-incidents" : null,
    (s) => endpoints.incidents({ limit: 100 }, s),
  );

  if (!allowed)
    return (
      <p className="text-[13px] text-ink-3">
        {refusalReason("create_report")} Viewers can open and download existing
        reports.
      </p>
    );

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (kind === "incident" && !incidentId) {
      setError("Pick the incident to report on.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const r = await endpoints.createReport(
        buildReportRequest(kind, { title, window: win, origin, incidentId }),
      );
      toast.push({ tone: "success", title: "Report created", body: r.title });
      router.push(`/reports/${r.id}`);
    } catch (err) {
      setError(toProblem(err).message);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      {fixedIncident ? null : (
        <Segmented
          label="Report kind"
          size="md"
          value={kind}
          onChange={(k) => {
            setKind(k);
            setError(null);
          }}
          options={[
            {
              value: "summary",
              label: "Summary",
              title: "Activity over a window",
            },
            {
              value: "incident",
              label: "Incident",
              title: "One incident, in full",
            },
          ]}
        />
      )}
      {kind === "summary" ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <Field label="Report window" htmlFor={ids.win}>
            <Select
              id={ids.win}
              value={win}
              onChange={(e) => setWin(e.target.value as TimeWindow)}
            >
              {WINDOWS.map((w) => (
                <option key={w} value={w}>
                  Last {WINDOW_LABEL[w]}
                </option>
              ))}
            </Select>
          </Field>
          <Field
            label="Report origin"
            htmlFor={ids.origin}
            hint="The report states every origin it contains."
          >
            <Select
              id={ids.origin}
              value={origin}
              onChange={(e) => setOrigin(e.target.value as Origin | "all")}
            >
              <option value="all">All origins</option>
              {ORIGINS.map((o) => (
                <option key={o} value={o}>
                  {ORIGIN_LABEL[o]} only
                </option>
              ))}
            </Select>
          </Field>
        </div>
      ) : fixedIncident ? null : (
        <Field
          label="Incident"
          htmlFor={ids.inc}
          hint="Any incident, of any age or status."
        >
          <Select
            id={ids.inc}
            value={incidentId}
            onChange={(e) => setIncidentId(e.target.value)}
            disabled={incidents.status !== "ok"}
          >
            <option value="">
              {incidents.status === "loading"
                ? "Loading incidents…"
                : incidents.status === "error"
                  ? "Incidents didn't load"
                  : "Choose an incident"}
            </option>
            {(incidents.data?.items ?? []).map((i) => (
              <option key={i.id} value={i.id}>
                {i.ref} ·{" "}
                {i.title.length > 70 ? `${i.title.slice(0, 70)}…` : i.title}
                {i.origin !== "live"
                  ? ` (${ORIGIN_LABEL[i.origin].toLowerCase()})`
                  : ""}
              </option>
            ))}
          </Select>
        </Field>
      )}
      <Field
        label="Title (optional)"
        htmlFor={ids.title}
        hint="Left empty, the API names it from the window or the incident."
      >
        <Input
          id={ids.title}
          value={title}
          maxLength={200}
          onChange={(e) => setTitle(e.target.value)}
        />
      </Field>
      {error ? (
        <p role="alert" className="text-[13px] text-[oklch(0.82_0.11_22)]">
          {error}
        </p>
      ) : null}
      <Button
        type="submit"
        variant="primary"
        loading={busy}
        icon={<FilePlus2 className="size-4" aria-hidden />}
      >
        Create report
      </Button>
    </form>
  );
}

/** On the incident page: one click makes an incident report and opens it. */
export function CreateIncidentReportButton({ incidentId }: { incidentId: string }) {
  const { user } = useSession();
  const router = useRouter();
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  if (!can(user?.role, "create_report")) return null;
  return (
    <Button
      variant="secondary"
      loading={busy}
      icon={<FilePlus2 className="size-4" aria-hidden />}
      onClick={async () => {
        setBusy(true);
        try {
          const r = await endpoints.createReport({ kind: "incident", incident_id: incidentId });
          toast.push({ tone: "success", title: "Report created", body: r.title });
          router.push(`/reports/${r.id}`);
        } catch (e) {
          toast.push({ tone: "error", title: "The report wasn't created", body: toProblem(e).message });
          setBusy(false);
        }
      }}
    >
      Create report
    </Button>
  );
}
