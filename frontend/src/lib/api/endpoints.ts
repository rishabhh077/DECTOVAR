import type { Origin, TimeWindow } from "@/lib/domain";
import { api } from "./client";
import type { Alert, AlertPage, FlowPage, Overview, Trends, NetworkStats, Run, RunPage, ScenarioPage, Topology } from "./types";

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
