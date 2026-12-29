import type {
  Alert,
  IncidentDetail,
  Incident,
  RuleDetectionStat,
} from "./types";
import type { Origin, Severity } from "@/lib/domain";

/**
 * Report `content`, as built by backend/dectovar/oracle/reports.py (contract v1.6: "the web app
 * shows report content through these keys"). The API types it as a free object, so this file
 * is the one place that names the keys; anything else falls back to the downloads.
 */
export interface SummaryContent {
  kind: "summary";
  window: string;
  window_start: string | null;
  origin_filter: Origin | null;
  origins: Origin[];
  origin_statement: string;
  events: {
    flows: number;
    auth_events: number;
    by_origin: Partial<Record<Origin, number>>;
  };
  alerts: {
    total: number;
    by_severity: Record<Severity, number>;
    by_status: Record<string, number>;
  };
  incidents: Incident[];
  incidents_total?: number;
  notable_alerts: Alert[];
  notable_alerts_total?: number;
  detections: RuleDetectionStat[];
}

export interface IncidentContent {
  kind: "incident";
  origins: Origin[];
  origin_statement: string;
  incident: IncidentDetail;
}

export type ReportContent = SummaryContent | IncidentContent;

export function readContent(c: unknown): ReportContent | null {
  if (!c || typeof c !== "object") return null;
  const k = (c as { kind?: unknown }).kind;
  if (
    k === "summary" &&
    typeof (c as SummaryContent).events === "object" &&
    typeof (c as SummaryContent).alerts === "object"
  )
    return c as SummaryContent;
  if (k === "incident" && typeof (c as IncidentContent).incident === "object")
    return c as IncidentContent;
  return null;
}

/** "25 of 210" when a list was cut short, otherwise the count alone. */
export function shownOf(shown: number, total: number | undefined): string {
  const t = total ?? shown;
  return t > shown
    ? `${shown.toLocaleString("en-GB")} of ${t.toLocaleString("en-GB")}`
    : t.toLocaleString("en-GB");
}
