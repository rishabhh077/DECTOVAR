/**
 * Pure helpers for the recorded demo: which recorded answer belongs to a request, and moving recorded times to now.
 * No data is made up here. An answer that was not recorded is refused by server.ts, never invented.
 */
export type Keys = Record<string, number>;
export interface Snapshot {
  keys: Keys;
  bodies: unknown[];
}
export interface Before extends Snapshot {
  at: number;
}
export interface Message {
  at: number;
  type: string;
  ts: string;
  data: unknown;
}
export interface During {
  run: { id: string; started_at: string };
  steps: { at: number; keys: Keys }[];
  bodies: unknown[];
  messages: Message[];
}
export interface After extends Snapshot {
  report: { incident_id: string; body: unknown; keys: Keys };
}

/** Same form as `url()` in web-demo/record.py: sorted parameters, empty ones left out. */
export function keyOf(path: string, q: Record<string, string | null>): string {
  const p = new URLSearchParams();
  for (const k of Object.keys(q).sort()) if (q[k]) p.append(k, q[k] as string);
  const s = p.toString();
  return s ? `${path}?${s}` : path;
}

const STAMP = /\b(20\d\d-\d\d-\d\d)([T ])(\d\d:\d\d:\d\d)(\.\d{3})?(Z| UTC)/g;

/** Move every timestamp in a recorded answer by `ms`. The form of each timestamp is kept. */
export function shiftTimes<T>(body: T, ms: number): T {
  const text = JSON.stringify(body).replace(STAMP, (_, day: string, sep: string, time: string, frac: string | undefined, zone: string) => {
    const iso = new Date(Date.parse(`${day}T${time}${frac ?? ""}Z`) + ms).toISOString();
    return `${iso.slice(0, 10)}${sep}${iso.slice(11, 19)}${frac ? iso.slice(19, 23) : ""}${zone}`;
  });
  return JSON.parse(text) as T;
}

/** The size each list was recorded with; smaller pages are cut from it. */
const LISTS: Record<string, number> = {
  "/flows": 25,
  "/alerts": 200,
  "/incidents": 100,
  "/actions": 100,
  "/reports": 100,
  "/runs": 20,
  "/intel/matches": 50,
  "/intel/indicators": 25,
  "/analysis/anomalies": 50,
};

interface Row {
  status?: string;
  severity?: string;
  title?: string;
  rule_id?: string;
  src_ip?: string | null;
  dst_ip?: string | null;
  src_ips?: string[];
  ref?: string;
  incident_id?: string | null;
  run_id?: string | null;
  [k: string]: unknown;
}

/** The API's own list filters, applied to a list that was recorded in full. */
function matches(path: string, row: Row, q: URLSearchParams): boolean {
  const status = q.getAll("status");
  if (status.length && !status.includes(row.status ?? "")) return false;
  const severity = q.getAll("severity");
  if (severity.length && !severity.includes(row.severity ?? "")) return false;
  for (const k of ["incident_id", "run_id"] as const) if (q.get(k) && q.get(k) !== row[k]) return false;
  const text = (path === "/alerts" || path === "/incidents") && q.get("q")?.trim().toLowerCase();
  if (text) {
    const fields = path === "/alerts" ? [row.title, row.rule_id, row.src_ip, row.dst_ip] : [row.title, row.src_ips?.join(" "), row.ref];
    if (!fields.some((f) => f?.toLowerCase().includes(text))) return false;
  }
  return true;
}

const FILTERS = new Set(["status", "severity", "incident_id", "run_id", "q", "sort", "order", "limit", "offset"]);

/** Find the recorded answer for a GET. `find` looks a key up in the recording. */
export function answer(path: string, q: URLSearchParams, find: (key: string) => unknown): unknown {
  const size = LISTS[path];
  if (!size) return find(keyOf(path, Object.fromEntries(q)));
  const base: Record<string, string | null> = { limit: String(size) };
  for (const [k, v] of q) if (!FILTERS.has(k)) base[k] = v;
  const page = find(keyOf(path, base)) as { items: Row[]; total: number } | undefined;
  if (!page) return undefined;
  const complete = page.items.length === page.total;
  // A filter on a list that was only recorded in part would give wrong totals.
  const filters = ["status", "severity", "incident_id", "run_id", "q"].some((k) => q.get(k));
  if (filters && !complete) return undefined;
  const items = page.items.filter((r) => matches(path, r, q));
  const sort = q.get("sort");
  if (sort) {
    const dir = q.get("order") === "asc" ? 1 : -1;
    items.sort((a, b) => dir * ((a[sort] as string | number) < (b[sort] as string | number) ? -1 : (a[sort] as string | number) > (b[sort] as string | number) ? 1 : 0));
  }
  const offset = Number(q.get("offset") ?? 0);
  const limit = Number(q.get("limit") ?? size);
  return { ...page, items: items.slice(offset, offset + limit), total: complete ? items.length : page.total };
}

/** Keys visible at `t` milliseconds into the run: the newest step that has the key. */
export function stepKey(during: During, t: number, key: string): number | undefined {
  for (let i = during.steps.length - 1; i >= 0; i--) {
    const s = during.steps[i];
    if (s.at <= t && key in s.keys) return s.keys[key];
  }
  return undefined;
}

/** When the run finished, in milliseconds after it started. */
export function endOf(during: During): number {
  const m = during.messages.find((x) => x.type === "run.updated" && (x.data as { status: string }).status !== "running");
  return m ? m.at : Infinity;
}
