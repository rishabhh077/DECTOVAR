import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ApiError, buildQuery, onSessionEnded, request } from "./client";

type Call = { url: string; init: RequestInit };

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

/** A fake fetch that answers from a routing function and records every call. */
function fakeFetch(route: (url: string, init: RequestInit, n: number) => Response | Promise<Response>) {
  const calls: Call[] = [];
  const impl = vi.fn(async (input: RequestInfo | URL, init: RequestInit = {}) => {
    const url = String(input);
    calls.push({ url, init });
    return route(url, init, calls.length);
  }) as unknown as typeof fetch;
  return { impl, calls };
}

beforeEach(() => {
  // jsdom has no Web Locks; the client falls back to a per-tab promise.
  Object.defineProperty(navigator, "locks", { value: undefined, configurable: true });
});

afterEach(() => {
  vi.useRealTimers();
});

describe("buildQuery", () => {
  it("drops empty values and repeats arrays", () => {
    expect(buildQuery({ window: "1h", severity: ["high", "critical"], q: "", x: null })).toBe("?window=1h&severity=high&severity=critical");
    expect(buildQuery({})).toBe("");
  });
});

describe("CSRF header", () => {
  it("is sent on every write, including auth, and not on reads", async () => {
    const { impl, calls } = fakeFetch(() => json(200, { ok: true }));
    await request("/auth/login", { method: "POST", body: { email: "a", password: "b" }, fetchImpl: impl });
    await request("/alerts/1", { method: "PATCH", body: { status: "acknowledged" }, fetchImpl: impl });
    await request("/runs/1", { method: "DELETE", fetchImpl: impl });
    await request("/alerts", { fetchImpl: impl });
    const h = calls.map((c) => (c.init.headers as Record<string, string>)["X-Requested-With"]);
    expect(h).toEqual(["dectovar", "dectovar", "dectovar", undefined]);
  });
});

describe("errors", () => {
  it("parses the contract's error body", async () => {
    const { impl } = fakeFetch(() => json(409, { error: { code: "conflict", message: "A run is already active.", request_id: "req-1" } }));
    const err = await request("/runs", { method: "POST", body: {}, fetchImpl: impl }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err).toMatchObject({ status: 409, code: "conflict", message: "A run is already active.", requestId: "req-1" });
  });
  it("reports 501 as an error, never as empty data", async () => {
    const { impl } = fakeFetch(() => json(501, { error: { code: "not_implemented", message: "Not built yet", request_id: "r" } }));
    await expect(request("/overview", { fetchImpl: impl })).rejects.toMatchObject({ status: 501, code: "not_implemented" });
  });
  it("reads Retry-After on 429", async () => {
    const { impl } = fakeFetch(() => json(429, { error: { code: "rate_limited", message: "Slow down", request_id: "r" } }, { "Retry-After": "120" }));
    await expect(request("/auth/login", { method: "POST", body: {}, fetchImpl: impl })).rejects.toMatchObject({ status: 429, retryAfter: 120 });
  });
  it("turns a network failure into status 0", async () => {
    const impl = vi.fn(async () => {
      throw new TypeError("Failed to fetch");
    }) as unknown as typeof fetch;
    await expect(request("/overview", { fetchImpl: impl })).rejects.toMatchObject({ status: 0, code: "network" });
  });
});

describe("401 refresh", () => {
  it("refreshes once and retries the request", async () => {
    let authed = false;
    const { impl, calls } = fakeFetch((url) => {
      if (url.endsWith("/auth/refresh")) {
        authed = true;
        return json(200, { user: {} });
      }
      return authed ? json(200, { items: [] }) : json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } });
    });
    await expect(request("/alerts", { fetchImpl: impl })).resolves.toEqual({ items: [] });
    expect(calls.map((c) => c.url)).toEqual(["/api/v1/alerts", "/api/v1/auth/refresh", "/api/v1/alerts"]);
  });

  it("shares a single refresh among parallel requests in a tab", async () => {
    let authed = false;
    let refreshes = 0;
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const { impl } = fakeFetch(async (url) => {
      if (url.endsWith("/auth/refresh")) {
        refreshes++;
        await gate;
        authed = true;
        return json(200, { user: {} });
      }
      return authed ? json(200, { url }) : json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } });
    });
    const all = Promise.all(["/a", "/b", "/c", "/d"].map((p) => request<{ url: string }>(p, { fetchImpl: impl })));
    await new Promise((r) => setTimeout(r, 0));
    release();
    const out = await all;
    expect(refreshes).toBe(1);
    expect(out.map((o) => o.url)).toEqual(["/api/v1/a", "/api/v1/b", "/api/v1/c", "/api/v1/d"]);
  });

  it("treats 409 from refresh as another tab having refreshed: retries, does not sign out", async () => {
    let n = 0;
    const ended = vi.fn();
    const off = onSessionEnded(ended);
    const { impl, calls } = fakeFetch((url) => {
      if (url.endsWith("/auth/refresh")) return json(409, { error: { code: "conflict", message: "already rotated", request_id: "r" } });
      n++;
      return n === 1 ? json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } }) : json(200, { ok: true });
    });
    await expect(request("/overview", { fetchImpl: impl })).resolves.toEqual({ ok: true });
    expect(calls.map((c) => c.url)).toEqual(["/api/v1/overview", "/api/v1/auth/refresh", "/api/v1/overview"]);
    expect(ended).not.toHaveBeenCalled();
    off();
  });

  it("signs out when refresh fails", async () => {
    const ended = vi.fn();
    const off = onSessionEnded(ended);
    const { impl } = fakeFetch((url) =>
      url.endsWith("/auth/refresh")
        ? json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } })
        : json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } }),
    );
    await expect(request("/overview", { fetchImpl: impl })).rejects.toMatchObject({ status: 401 });
    expect(ended).toHaveBeenCalledTimes(1);
    off();
  });

  it("never refreshes on the auth endpoints themselves", async () => {
    const { impl, calls } = fakeFetch(() => json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } }));
    await expect(request("/auth/login", { method: "POST", body: {}, fetchImpl: impl })).rejects.toMatchObject({ status: 401 });
    expect(calls).toHaveLength(1);
  });

  it("probes the session before refreshing when tabs share a lock", async () => {
    const lockRequest = vi.fn(async (_name: string, cb: () => Promise<boolean>) => cb());
    Object.defineProperty(navigator, "locks", { value: { request: lockRequest }, configurable: true });
    let n = 0;
    const { impl, calls } = fakeFetch((url) => {
      if (url.endsWith("/auth/me")) return json(200, { id: "u" }); // another tab already refreshed
      n++;
      return n === 1 ? json(401, { error: { code: "unauthenticated", message: "x", request_id: "r" } }) : json(200, { ok: true });
    });
    await expect(request("/overview", { fetchImpl: impl })).resolves.toEqual({ ok: true });
    expect(lockRequest).toHaveBeenCalledTimes(1);
    expect(calls.map((c) => c.url)).toEqual(["/api/v1/overview", "/api/v1/auth/me", "/api/v1/overview"]);
  });
});

describe("API down behind the web server", () => {
  it("reports a non-JSON 5xx from the forwarder as unreachable", async () => {
    const { impl } = fakeFetch(() => new Response("Internal Server Error", { status: 500, headers: { "Content-Type": "text/plain" } }));
    await expect(request("/config", { fetchImpl: impl })).rejects.toMatchObject({ status: 0, code: "network" });
  });
  it("keeps a JSON 500 from the API as a server error", async () => {
    const { impl } = fakeFetch(() => json(500, { error: { code: "internal", message: "Internal error", request_id: "r9" } }));
    await expect(request("/config", { fetchImpl: impl })).rejects.toMatchObject({ status: 500, code: "internal", requestId: "r9" });
  });
});
