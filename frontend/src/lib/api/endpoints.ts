import type { Origin, TimeWindow } from "@/lib/domain";
import { api } from "./client";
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
  assignable: (signal?: AbortSignal) => api.get<UserRefList>("/users/assignable", undefined, signal),
  overview: (q: WindowOrigin, signal?: AbortSignal) => api.get<Overview>("/overview", { ...q }, signal),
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
