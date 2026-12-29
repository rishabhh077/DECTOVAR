import type { Origin, TimeWindow } from "@/lib/domain";
import { api, request } from "./client";
import type {
  Alert,
  AlertDetail,
  AlertPage,
  FlowPage,
  Incident,
  IncidentDetail,
  IncidentPage,
  IncidentPatch,
  NetworkStats,
  Overview,
  Paths,
  RelatedIncidents,
  Report,
  ReportCreate,
  ReportDetail,
  ReportPage,
  Detections,
  ActionCreate,
  AnomalyPage,
  AuditPage,
  Rule,
  RulePage,
  RulePatch,
  SensorCreated,
  SensorPage,
  User,
  UserCreate,
  UserPage,
  UserPatch,
  EvaluationSummary,
  IndicatorPage,
  ModelInfo,
  ScoreDistribution,
  IntelMatchPage,
  IpReport,
  Provider,
  ProviderPage,
  ActionPage,
  ResponseAction,
  Run,
  RunPage,
  ScenarioPage,
  Topology,
  Trends,
  UserRefList,
} from "./types";

type GetQuery<P extends keyof Paths> = Paths[P] extends { get: { parameters: { query?: infer Q } } } ? NonNullable<Q> : never;
export type AlertQuery = GetQuery<"/api/v1/alerts">;
export type IncidentQuery = GetQuery<"/api/v1/incidents">;
const id = (v: string) => encodeURIComponent(v);
type TimelineEntry = IncidentDetail["timeline"][number];
type AlertNote = AlertDetail["notes"][number];

/** Typed wrappers for the routes the screens use. Paths and shapes come from the generated schema. */
export interface WindowOrigin {
  window?: TimeWindow;
  origin?: Origin | null;
}

export const endpoints = {
  networkStats: (q: WindowOrigin, signal?: AbortSignal) => api.get<NetworkStats>("/network/stats", { ...q }, signal),
  topology: (q: WindowOrigin, signal?: AbortSignal) => api.get<Topology>("/network/topology", { ...q }, signal),
  flows: (q: WindowOrigin & { limit?: number; offset?: number; ip?: string; min_anomaly?: number; run_id?: string }, signal?: AbortSignal) =>
    api.get<FlowPage>("/flows", { ...q }, signal),
  alerts: (
    q: WindowOrigin & { limit?: number; offset?: number; sort?: "created_at" | "risk_score" | "last_seen"; order?: "asc" | "desc"; run_id?: string; status?: Alert["status"][]; severity?: Alert["severity"][] },
    signal?: AbortSignal,
  ) => api.get<AlertPage>("/alerts", { ...q }, signal),
  alertList: (q: AlertQuery, signal?: AbortSignal) => api.get<AlertPage>("/alerts", { ...q }, signal),
  alert: (alertId: string, signal?: AbortSignal) => api.get<AlertDetail>(`/alerts/${id(alertId)}`, undefined, signal),
  setAlertStatus: (alertId: string, status: Alert["status"]) => api.patch<AlertDetail>(`/alerts/${id(alertId)}`, { status }),
  alertNote: (alertId: string, body: string) => api.post<AlertNote>(`/alerts/${id(alertId)}/notes`, { body }),
  escalate: (alertId: string, incident_id?: string | null) =>
    api.post<Incident>(`/alerts/${id(alertId)}/escalate`, incident_id ? { incident_id } : {}),
  incidents: (q: IncidentQuery, signal?: AbortSignal) => api.get<IncidentPage>("/incidents", { ...q }, signal),
  incident: (incidentId: string, signal?: AbortSignal) => api.get<IncidentDetail>(`/incidents/${id(incidentId)}`, undefined, signal),
  patchIncident: (incidentId: string, patch: IncidentPatch) => api.patch<IncidentDetail>(`/incidents/${id(incidentId)}`, patch),
  incidentNote: (incidentId: string, body: string) => api.post<TimelineEntry>(`/incidents/${id(incidentId)}/notes`, { body }),
  related: (incidentId: string, signal?: AbortSignal) => api.get<RelatedIncidents>(`/incidents/${id(incidentId)}/related`, undefined, signal),
  reports: (q: { origin?: Origin | null; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<ReportPage>("/reports", { ...q }, signal),
  report: (reportId: string, signal?: AbortSignal) => api.get<ReportDetail>(`/reports/${id(reportId)}`, undefined, signal),
  createReport: (body: ReportCreate) => api.post<Report>("/reports", body),
  detections: (q: WindowOrigin, signal?: AbortSignal) => api.get<Detections>("/analytics/detections", { ...q }, signal),
  actions: (q: { status?: ResponseAction["status"][]; incident_id?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<ActionPage>("/actions", { ...q }, signal),
  proposeAction: (incidentId: string, body: ActionCreate) => api.post<ResponseAction>(`/incidents/${id(incidentId)}/actions`, body),
  decideAction: (actionId: string, decision: "approve" | "reject", note?: string) =>
    api.post<ResponseAction>(`/actions/${id(actionId)}/decision`, { decision, ...(note ? { note } : {}) }),
  completeAction: (actionId: string, note?: string) => api.post<ResponseAction>(`/actions/${id(actionId)}/complete`, note ? { note } : {}),
  providers: (signal?: AbortSignal) => api.get<ProviderPage>("/intel/providers", undefined, signal),
  syncProvider: (providerId: string) => api.post<Provider>(`/intel/providers/${id(providerId)}/sync`),
  ipReport: (ip: string, signal?: AbortSignal) => api.get<IpReport>(`/intel/ip/${encodeURIComponent(ip)}`, undefined, signal),
  indicators: (q: { q?: string; provider_id?: string; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<IndicatorPage>("/intel/indicators", { ...q }, signal),
  intelMatches: (q: WindowOrigin & { limit?: number; offset?: number }, signal?: AbortSignal) => api.get<IntelMatchPage>("/intel/matches", { ...q }, signal),
  // Settings (admin) and profile.
  rules: (signal?: AbortSignal) => api.get<RulePage>("/rules", undefined, signal),
  patchRule: (ruleId: string, body: RulePatch) => api.patch<Rule>(`/rules/${id(ruleId)}`, body),
  users: (q: { limit?: number; offset?: number }, signal?: AbortSignal) => api.get<UserPage>("/users", { ...q }, signal),
  createUser: (body: UserCreate) => api.post<User>("/users", body),
  patchUser: (userId: string, body: UserPatch) => api.patch<User>(`/users/${id(userId)}`, body),
  sensors: (signal?: AbortSignal) => api.get<SensorPage>("/sensors", undefined, signal),
  createSensor: (name: string) => api.post<SensorCreated>("/sensors", { name }),
  deleteSensor: (sensorId: string) => api.del<void>(`/sensors/${id(sensorId)}`),
  audit: (q: { action?: string; actor_id?: string; target_type?: string; window?: TimeWindow; limit?: number; offset?: number }, signal?: AbortSignal) =>
    api.get<AuditPage>("/audit", { ...q }, signal),
  me: (signal?: AbortSignal) => api.get<User>("/auth/me", undefined, signal),
  updateMe: (name: string) => api.patch<User>("/auth/me", { name }),
  changePassword: (current_password: string, new_password: string) => api.post<void>("/auth/change-password", { current_password, new_password }),
  assignable: (signal?: AbortSignal) => api.get<UserRefList>("/users/assignable", undefined, signal),
  overview: (q: WindowOrigin, signal?: AbortSignal) => api.get<Overview>("/overview", { ...q }, signal),
  model: (signal?: AbortSignal) => api.get<ModelInfo>("/analysis/model", undefined, signal),
  anomalies: (q: WindowOrigin & { limit?: number; offset?: number }, signal?: AbortSignal) => api.get<AnomalyPage>("/analysis/anomalies", { ...q }, signal),
  scoreDistribution: (q: WindowOrigin, signal?: AbortSignal) => api.get<ScoreDistribution>("/analysis/score-distribution", { ...q }, signal),
  evaluation: (signal?: AbortSignal) => api.get<EvaluationSummary>("/analytics/evaluation", undefined, signal),
  trends: (q: WindowOrigin, signal?: AbortSignal) => api.get<Trends>("/analytics/trends", { ...q }, signal),
  scenarios: (signal?: AbortSignal) => api.get<ScenarioPage>("/scenarios", undefined, signal),
  runs: (signal?: AbortSignal) => api.get<RunPage>("/runs", { limit: 20 }, signal),
  startRun: (scenario_id: string, speed: 1 | 5 | 10 | 20) => api.post<Run>("/runs", { scenario_id, speed }),
  stopRun: (id: string) => api.post<Run>(`/runs/${encodeURIComponent(id)}/stop`),
  deleteRun: (id: string) => api.del<void>(`/runs/${encodeURIComponent(id)}`),
};

/**
 * Events by origin for a window, from three one-row flow queries (their `total`s).
 * NetworkStats has no origin breakdown, and a page must say what it is made of.
 */
export async function flowOriginCounts(window: TimeWindow, signal?: AbortSignal): Promise<Record<Origin, number>> {
  const [live, replay, simulation] = await Promise.all(
    (["live", "replay", "simulation"] as const).map((origin) => endpoints.flows({ window, origin, limit: 1 }, signal).then((p) => p.total)),
  );
  return { live, replay, simulation };
}

export type ReportFormat = "pdf" | "csv" | "json";

/** Filename from Content-Disposition, or a fallback. Quotes and path parts are stripped. */
export function attachmentName(header: string | null, fallback: string): string {
  const m = header?.match(/filename\*?=(?:UTF-8'')?"?([^";]+)"?/i);
  const raw = m ? decodeURIComponent(m[1]) : fallback;
  return raw.replace(/[\\/]/g, "-").trim() || fallback;
}

/**
 * Download a report file. Goes through the API client so an expired session is refreshed
 * once, like any other request; the file is handed to the browser as a blob.
 */
export async function downloadReport(reportId: string, format: ReportFormat): Promise<string> {
  const res = await request<Response>(`/reports/${id(reportId)}/download`, { query: { format }, raw: true });
  const blob = await res.blob();
  const name = attachmentName(res.headers.get("Content-Disposition"), `dectovar-report.${format}`);
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.rel = "noopener";
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return name;
}
