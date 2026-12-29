/**
 * HTTP client for /api/v1 (same origin; Next rewrites it to FastAPI).
 *
 * - Cookies carry auth (httpOnly), so `credentials: "same-origin"`.
 * - Every POST/PATCH/DELETE sends `X-Requested-With: dectovar` (CONTRACT v1.1, CSRF).
 * - A 401 triggers one shared refresh (`POST /auth/refresh`); the original request is
 *   retried once. If refresh fails, listeners are told the session ended.
 * - Errors become `ApiError` with the contract's `{error: {code, message, request_id}}`.
 *   Network failure is status 0.
 */

export const API_BASE = "/api/v1";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId?: string;
  readonly details?: unknown;
  readonly retryAfter?: number;

  constructor(init: { status: number; code: string; message: string; requestId?: string; details?: unknown; retryAfter?: number }) {
    super(init.message);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.requestId = init.requestId;
    this.details = init.details;
    this.retryAfter = init.retryAfter;
  }
}

export type Query = Record<string, string | number | boolean | null | undefined | readonly (string | number)[]>;

export function buildQuery(q?: Query): string {
  if (!q) return "";
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(q)) {
    if (v == null || v === "") continue;
    if (Array.isArray(v)) for (const item of v) p.append(k, String(item));
    else p.append(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : "";
}

type Listener = () => void;
const sessionEndedListeners = new Set<Listener>();

/** Subscribe to "the session ended and refresh could not renew it". */
export function onSessionEnded(fn: Listener): () => void {
  sessionEndedListeners.add(fn);
  return () => sessionEndedListeners.delete(fn);
}

let refreshing: Promise<boolean> | null = null;
/** Bumped after every successful refresh, so a request can tell whether one happened since it was sent. */
let refreshGeneration = 0;

const REFRESH_HEADERS = { "X-Requested-With": "dectovar", Accept: "application/json" };

async function doRefresh(fetchImpl: typeof fetch, sessionProbe: boolean): Promise<boolean> {
  // Another tab may have rotated the refresh token while we waited for the lock; the
  // cookies are shared, so check first. Presenting an already-rotated refresh token
  // would revoke the whole session (CONTRACT, /auth/refresh).
  if (sessionProbe) {
    try {
      const me = await fetchImpl(`${API_BASE}/auth/me`, { credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store" });
      if (me.ok) return true;
    } catch {
      return false;
    }
  }
  try {
    const r = await fetchImpl(`${API_BASE}/auth/refresh`, { method: "POST", credentials: "same-origin", headers: REFRESH_HEADERS });
    // 409 (CONTRACT v1.2): another tab refreshed first. Its new cookies are ours too,
    // so this is not a sign-out; the caller retries the original request once.
    return r.ok || r.status === 409;
  } catch {
    return false;
  }
}

/**
 * One refresh at a time. Within a tab, concurrent 401s share one promise; across tabs,
 * the Web Locks API serialises refreshes so two tabs never present the same token.
 */
export function refreshSession(fetchImpl: typeof fetch = fetch): Promise<boolean> {
  if (!refreshing) {
    const locks = typeof navigator !== "undefined" ? (navigator as Navigator & { locks?: LockManager }).locks : undefined;
    const run: Promise<boolean> = locks
      ? (locks.request("dectovar-auth-refresh", () => doRefresh(fetchImpl, true)) as unknown as Promise<boolean>)
      : doRefresh(fetchImpl, false);
    const p = run
      .then((ok) => {
        if (ok) refreshGeneration++;
        return ok;
      })
      .finally(() => {
        refreshing = null;
      });
    refreshing = p;
    return p;
  }
  return refreshing;
}

const NO_REFRESH = new Set(["/auth/login", "/auth/demo", "/auth/refresh", "/auth/logout", "/auth/token"]);

export interface RequestOptions {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  query?: Query;
  body?: unknown;
  signal?: AbortSignal;
  /** Return the raw Response (downloads). */
  raw?: boolean;
  fetchImpl?: typeof fetch;
}

export async function parseError(res: Response): Promise<ApiError> {
  let code = "http_error";
  let message = res.statusText || `Request failed with status ${res.status}`;
  let requestId: string | undefined;
  let details: unknown;
  try {
    const j = (await res.json()) as { error?: { code?: string; message?: string; request_id?: string; details?: unknown } };
    if (j && typeof j === "object" && j.error) {
      code = j.error.code ?? code;
      message = j.error.message ?? message;
      requestId = j.error.request_id;
      details = j.error.details;
    }
  } catch {
    // Not JSON: keep the status text.
  }
  const ra = res.headers.get("Retry-After");
  return new ApiError({
    status: res.status,
    code,
    message,
    requestId: requestId ?? res.headers.get("X-Request-ID") ?? undefined,
    details,
    retryAfter: ra ? Number(ra) || undefined : undefined,
  });
}

export async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const { method = "GET", query, body, signal, raw, fetchImpl = fetch } = opts;
  const url = `${API_BASE}${path}${buildQuery(query)}`;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (method !== "GET") headers["X-Requested-With"] = "dectovar";
  let payload: BodyInit | undefined;
  if (body instanceof URLSearchParams) {
    payload = body;
  } else if (body !== undefined) {
    headers["Content-Type"] = "application/json";
    payload = JSON.stringify(body);
  }

  const send = () => fetchImpl(url, { method, headers, body: payload, signal, credentials: "same-origin", cache: "no-store" });

  const sentAtGeneration = refreshGeneration;
  let res: Response;
  try {
    res = await send();
  } catch (e) {
    if ((e as Error)?.name === "AbortError") throw e;
    throw new ApiError({ status: 0, code: "network", message: "The API could not be reached." });
  }

  if (res.status === 401 && !NO_REFRESH.has(path)) {
    // If a refresh finished after this request went out, the cookies are already new: just retry.
    const ok = refreshGeneration !== sentAtGeneration || (await refreshSession(fetchImpl));
    if (ok) {
      try {
        res = await send();
      } catch (e) {
        if ((e as Error)?.name === "AbortError") throw e;
        throw new ApiError({ status: 0, code: "network", message: "The API could not be reached." });
      }
    }
    if (res.status === 401) {
      sessionEndedListeners.forEach((fn) => fn());
    }
  }

  if (!res.ok) {
    // The API always answers errors in JSON. A bare 5xx comes from the web server's
    // forwarder when FastAPI is down: report it as unreachable, like a network error.
    if (res.status >= 500 && !(res.headers.get("Content-Type") ?? "").includes("json")) {
      throw new ApiError({ status: 0, code: "network", message: "The API could not be reached." });
    }
    throw await parseError(res);
  }
  if (raw) return res as unknown as T;
  if (res.status === 204) return undefined as T;
  const ct = res.headers.get("Content-Type") ?? "";
  if (!ct.includes("json")) return (await res.text()) as unknown as T;
  return (await res.json()) as T;
}

export const api = {
  get: <T>(path: string, query?: Query, signal?: AbortSignal) => request<T>(path, { query, signal }),
  post: <T>(path: string, body?: unknown) => request<T>(path, { method: "POST", body }),
  patch: <T>(path: string, body?: unknown) => request<T>(path, { method: "PATCH", body }),
  del: <T>(path: string) => request<T>(path, { method: "DELETE" }),
};

export function isApiError(e: unknown): e is ApiError {
  return e instanceof ApiError;
}

/** A plain object for <ErrorState>. */
export function toProblem(e: unknown): { status: number; code: string; message: string; requestId?: string } {
  if (e instanceof ApiError) return { status: e.status, code: e.code, message: e.message, requestId: e.requestId };
  return { status: -1, code: "unknown", message: e instanceof Error ? e.message : "Something went wrong." };
}
