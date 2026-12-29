import { answer, endOf, shiftTimes, stepKey, type After, type Before, type During, type Message } from "./recording";

/**
 * Stands in for the DECTOVAR API in the browser demo and answers from the recording. Nothing leaves the page: the only
 * requests are for the demo's own files. Changes are refused with an explanation instead of being pretended.
 */
const FILES = `${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/recording/`;
const STORE = "dectovar-demo";
/** After this long the demo starts afresh, so "last 15 minutes" never shows an old session. */
const MAX_AGE_MS = 10 * 60_000;

interface Session {
  opened: number;
  started: number | null;
  reported: boolean;
  signedOut: boolean;
}

const cache = new Map<string, Promise<unknown>>();
function load<T>(name: string, get: typeof fetch): Promise<T> {
  let p = cache.get(name);
  if (!p) {
    p = get(`${FILES}${name}.json`).then((r) => {
      if (!r.ok) throw new TypeError(`recording ${name}: ${r.status}`);
      return r.json();
    });
    p.catch(() => cache.delete(name));
    cache.set(name, p);
  }
  return p as Promise<T>;
}

function fresh(): Session {
  return { opened: Date.now(), started: null, reported: false, signedOut: false };
}

let memory: Session | null = null;
export function session(): Session {
  let s = memory;
  if (!s) {
    try {
      s = JSON.parse(sessionStorage.getItem(STORE) ?? "null") as Session | null;
    } catch {
      s = null;
    }
    // Only a new page load may start afresh; an open page keeps its session.
    if (!s || Date.now() - (s.started ?? s.opened) > MAX_AGE_MS) s = fresh();
    memory = s;
    keep(s);
  }
  return s;
}
function keep(s: Session) {
  memory = s;
  try {
    sessionStorage.setItem(STORE, JSON.stringify(s));
  } catch {
    // Private mode: the demo still works, a reload starts it again.
  }
}

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
// 422, not 403: the screens explain a 403 as a missing role, which would be the wrong reason here.
const refuse = (status: number, code: string, message: string) => json({ error: { code, message } }, status);
const READ_ONLY = "This is a recorded demo, so changes aren't saved. In the full app, this works.";

type PlayListener = () => void;
const playListeners = new Set<PlayListener>();

async function get(path: string, q: URLSearchParams, real: typeof fetch): Promise<Response> {
  const s = session();
  if (path === "/auth/me" && s.signedOut) return refuse(401, "unauthenticated", "Signed out.");
  const before = await load<Before>("before", real);
  let shift = s.opened - before.at;
  let find = (k: string): unknown => (k in before.keys ? before.bodies[before.keys[k]] : undefined);

  if (s.started !== null) {
    const [during, after] = await Promise.all([load<During>("during", real), load<After>("after", real)]);
    shift = s.started - Date.parse(during.run.started_at);
    const t = Date.now() - s.started;
    const early = find;
    const late = (k: string): unknown => {
      if (s.reported && k in after.report.keys) return after.bodies[after.report.keys[k]];
      return k in after.keys ? after.bodies[after.keys[k]] : undefined;
    };
    find =
      t >= endOf(during)
        ? late
        : (k) => {
            const i = stepKey(during, t, k);
            return i !== undefined ? during.bodies[i] : (early(k) ?? undefined);
          };
  }

  if (path.endsWith("/download")) {
    const file = find(`${path}?format=${q.get("format")}`) as { type: string; base64: string } | undefined;
    if (!file) return refuse(404, "not_found", "This file isn't part of the recording.");
    return new Response(Uint8Array.from(atob(file.base64), (c) => c.charCodeAt(0)), { headers: { "Content-Type": file.type } });
  }
  const body = answer(path, q, find);
  if (body === undefined) return refuse(404, "not_found", "This isn't part of the recording. The full app can show it.");
  // The model was trained, and the rules were tested, on the real dates.
  const fixed = path === "/analysis/model" || path === "/analytics/evaluation" || path === "/scenarios";
  return json(fixed ? body : shiftTimes(body, shift));
}

async function write(method: string, path: string, body: Record<string, unknown>, real: typeof fetch): Promise<Response> {
  const s = session();
  if (path === "/auth/ws-ticket") return s.signedOut ? refuse(401, "unauthenticated", "Signed out.") : json({ ticket: "recorded", expires_in: 30 });
  if (path === "/auth/logout") {
    keep({ ...s, signedOut: true });
    return new Response(null, { status: 204 });
  }
  if (path === "/auth/refresh") return refuse(401, "unauthenticated", "Signed out.");
  if (path === "/auth/login") return refuse(422, "recorded_demo", "The recorded demo has no accounts. Choose “Open the interactive demo” below.");
  if (path === "/auth/demo") {
    keep({ ...s, signedOut: false });
    const before = await load<Before>("before", real);
    return json({ user: before.bodies[before.keys["/auth/me"]] });
  }
  if (path === "/runs" && method === "POST") {
    if (body.scenario_id !== "multi_stage") return refuse(422, "recorded_demo", "Only the multi-stage attack was recorded for this demo. The full app runs every scenario.");
    if (body.speed !== 20) return refuse(422, "recorded_demo", "The run was recorded at 20× speed. Choose 20× to play it.");
    const [during] = await Promise.all([load<During>("during", real), load<After>("after", real)]);
    if (s.started !== null && Date.now() - s.started < endOf(during)) return refuse(409, "conflict", "A run is in progress.");
    const again = s.started !== null;
    const started = Date.now();
    keep({ ...s, started, reported: false });
    // A second play begins from a clean page: the rows on screen belong to the first one.
    if (again) window.location.reload();
    else playListeners.forEach((fn) => fn());
    return json(shiftTimes(during.run, started - Date.parse(during.run.started_at)), 201);
  }
  if (path.startsWith("/runs/")) return refuse(422, "recorded_demo", "A recorded run can't be stopped or deleted. It ends by itself after about 20 seconds.");
  if (path === "/reports" && method === "POST") {
    if (s.started !== null) {
      const [during, after] = await Promise.all([load<During>("during", real), load<After>("after", real)]);
      if (body.kind === "incident" && body.incident_id === after.report.incident_id && Date.now() - s.started >= endOf(during)) {
        keep({ ...s, reported: true });
        return json(shiftTimes(after.report.body, s.started - Date.parse(during.run.started_at)), 201);
      }
    }
    return refuse(422, "recorded_demo", "In this recorded demo you can create one report: the incident report for the attack you play. Finished reports are in the list.");
  }
  return refuse(422, "recorded_demo", READ_ONLY);
}

/** The part of WebSocket that src/lib/ws/socket.ts uses, playing the recorded messages at their recorded pace. */
function demoSocket(real: typeof fetch) {
  return class DemoSocket {
    readyState = 0;
    onopen: ((e: unknown) => void) | null = null;
    onmessage: ((e: { data: string }) => void) | null = null;
    onclose: ((e: { code: number }) => void) | null = null;
    onerror: ((e: unknown) => void) | null = null;
    private seq = 0;
    private timer: ReturnType<typeof setTimeout> | null = null;
    private play = () => void this.start(true);

    constructor() {
      setTimeout(() => {
        if (this.readyState !== 0) return;
        this.readyState = 1;
        this.onopen?.({});
        this.emit("hello", new Date().toISOString(), {});
        playListeners.add(this.play);
        if (session().started !== null) void this.start(false);
      }, 0);
    }

    private emit(type: string, ts: string, data: unknown) {
      this.onmessage?.({ data: JSON.stringify({ type, seq: ++this.seq, ts, data }) });
    }

    private async start(fromTheTop: boolean) {
      const during = await load<During>("during", real);
      const started = session().started;
      if (started === null || this.readyState !== 1) return;
      const shift = started - Date.parse(during.run.started_at);
      const joined = fromTheTop ? 0 : Date.now() - started;
      let i = during.messages.findIndex((m) => m.at >= joined);
      if (i < 0) return;
      const next = () => {
        if (this.readyState !== 1) return;
        const t = Date.now() - started;
        const due: Message[] = [];
        while (i < during.messages.length && during.messages[i].at <= t) due.push(during.messages[i++]);
        for (const m of due) {
          const d = shiftTimes(m, shift);
          this.emit(d.type, d.ts, d.data);
        }
        if (i < during.messages.length) this.timer = setTimeout(next, Math.max(10, during.messages[i].at - (Date.now() - started)));
      };
      next();
    }

    send() {}

    close(code = 1000) {
      this.readyState = 3;
      playListeners.delete(this.play);
      if (this.timer) clearTimeout(this.timer);
      this.onclose?.({ code });
    }
  };
}

export function install(): void {
  const w = window as typeof window & { __dectovarDemo?: true };
  if (w.__dectovarDemo) return;
  w.__dectovarDemo = true;
  const real = window.fetch.bind(window);
  window.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    if (!url.startsWith("/api/v1/")) return real(input, init);
    const u = new URL(url, window.location.origin);
    const path = decodeURIComponent(u.pathname.slice("/api/v1".length));
    const method = init?.method ?? "GET";
    const res =
      method === "GET"
        ? await get(path, u.searchParams, real)
        : await write(method, path, typeof init?.body === "string" ? (JSON.parse(init.body) as Record<string, unknown>) : {}, real);
    if (init?.signal?.aborted) throw new DOMException("Aborted", "AbortError");
    return res;
  };
  window.WebSocket = demoSocket(real) as unknown as typeof WebSocket;
  // Fetch the run while the visitor reads the first page, so it starts at once.
  window.setTimeout(() => {
    void load("during", real).catch(() => {});
    void load("after", real).catch(() => {});
  }, 2500);
}
