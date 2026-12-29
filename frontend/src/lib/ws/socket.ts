import { api, refreshSession } from "@/lib/api/client";
import { backoffMs, checkSeq, initialSeq, type SeqState } from "./sequencer";

/**
 * The live notification channel. REST stays the source of truth: whenever this client
 * might have missed something (first connect after a drop, a `seq` gap, a slow-client
 * close) it emits "resync" and screens refetch.
 *
 * Close codes (CONTRACT): 4401 bad or ended ticket/session → one refresh, then sign-out;
 * 4403 bad origin → stop (a config problem, retrying will not help); 4408 too slow →
 * reconnect and resync.
 */
export type SocketState = "idle" | "connecting" | "open" | "reconnecting" | "offline" | "refused";

export interface Envelope {
  type: string;
  seq: number;
  ts: string;
  data: unknown;
}

type Handler = (msg: Envelope) => void;

export interface LiveSocketOptions {
  url: string;
  getTicket?: () => Promise<string>;
  refresh?: () => Promise<boolean>;
  onSessionEnded?: () => void;
  WebSocketImpl?: typeof WebSocket;
  setTimeoutImpl?: (fn: () => void, ms: number) => unknown;
  clearTimeoutImpl?: (h: unknown) => void;
  random?: () => number;
}

export class LiveSocket {
  private ws: WebSocket | null = null;
  private seq: SeqState = initialSeq();
  private attempt = 0;
  private everOpened = false;
  private stopped = true;
  private timer: unknown = null;
  private handlers = new Map<string, Set<Handler>>();
  private stateListeners = new Set<(s: SocketState) => void>();
  private resyncListeners = new Set<(reason: string) => void>();
  private refreshedFor401 = false;
  state: SocketState = "idle";

  constructor(private opts: LiveSocketOptions) {}

  /** Replace the handler for "the session has ended"; returns a function that clears it. */
  setSessionEndedHandler(fn: () => void): () => void {
    this.opts.onSessionEnded = fn;
    return () => {
      if (this.opts.onSessionEnded === fn) this.opts.onSessionEnded = undefined;
    };
  }

  start(): void {
    if (!this.stopped) return;
    this.stopped = false;
    void this.connect();
  }

  stop(): void {
    this.stopped = true;
    this.clearTimer();
    const ws = this.ws;
    this.ws = null;
    if (ws && ws.readyState <= 1) ws.close(1000, "client stop");
    this.setState("idle");
  }

  on(type: string, fn: Handler): () => void {
    let set = this.handlers.get(type);
    if (!set) this.handlers.set(type, (set = new Set()));
    set.add(fn);
    return () => set!.delete(fn);
  }

  onState(fn: (s: SocketState) => void): () => void {
    this.stateListeners.add(fn);
    return () => this.stateListeners.delete(fn);
  }

  onResync(fn: (reason: string) => void): () => void {
    this.resyncListeners.add(fn);
    return () => this.resyncListeners.delete(fn);
  }

  private setState(s: SocketState) {
    if (this.state === s) return;
    this.state = s;
    this.stateListeners.forEach((fn) => fn(s));
  }

  private resync(reason: string) {
    this.resyncListeners.forEach((fn) => fn(reason));
  }

  private clearTimer() {
    if (this.timer != null) (this.opts.clearTimeoutImpl ?? clearTimeout)(this.timer as ReturnType<typeof setTimeout>);
    this.timer = null;
  }

  private schedule(reason: "reconnecting" | "offline") {
    if (this.stopped) return;
    this.setState(reason);
    const delay = backoffMs(this.attempt++, this.opts.random);
    this.clearTimer();
    this.timer = (this.opts.setTimeoutImpl ?? setTimeout)(() => void this.connect(), delay);
  }

  private async connect(): Promise<void> {
    if (this.stopped) return;
    this.setState(this.everOpened ? "reconnecting" : "connecting");
    let ticket: string;
    try {
      ticket = await (this.opts.getTicket ?? defaultTicket)();
    } catch (e) {
      const status = (e as { status?: number })?.status;
      if (status === 401) {
        this.opts.onSessionEnded?.();
        this.stop();
        return;
      }
      this.schedule(status === 0 ? "offline" : "reconnecting");
      return;
    }
    if (this.stopped) return;

    const WS = this.opts.WebSocketImpl ?? WebSocket;
    const sep = this.opts.url.includes("?") ? "&" : "?";
    let ws: WebSocket;
    try {
      ws = new WS(`${this.opts.url}${sep}ticket=${encodeURIComponent(ticket)}`);
    } catch {
      this.schedule("offline");
      return;
    }
    this.ws = ws;
    this.seq = initialSeq();

    ws.onopen = () => {
      if (this.ws !== ws) return;
      this.attempt = 0;
      this.setState("open");
      // Anything could have happened while we were away.
      if (this.everOpened) this.resync("reconnect");
      this.everOpened = true;
    };

    ws.onmessage = (ev: MessageEvent) => {
      if (this.ws !== ws) return;
      let msg: Envelope;
      try {
        msg = JSON.parse(typeof ev.data === "string" ? ev.data : "") as Envelope;
      } catch {
        return;
      }
      if (!msg || typeof msg.type !== "string") return;
      const { state, verdict } = checkSeq(this.seq, msg.seq);
      if (verdict === "stale") return;
      this.seq = state;
      if (verdict === "gap") this.resync("gap");
      if (msg.type === "ping") {
        try {
          ws.send(JSON.stringify({ type: "pong" }));
        } catch {
          /* closing */
        }
        return;
      }
      if (msg.type === "hello") this.refreshedFor401 = false;
      this.handlers.get(msg.type)?.forEach((fn) => fn(msg));
      this.handlers.get("*")?.forEach((fn) => fn(msg));
    };

    ws.onclose = (ev: CloseEvent) => {
      if (this.ws !== ws) return;
      this.ws = null;
      if (this.stopped) return;
      if (ev.code === 4403) {
        this.setState("refused");
        return;
      }
      if (ev.code === 4401) {
        if (this.refreshedFor401) {
          this.opts.onSessionEnded?.();
          this.stop();
          return;
        }
        this.refreshedFor401 = true;
        void (this.opts.refresh ?? (() => refreshSession()))().then((ok) => {
          if (!ok) {
            this.opts.onSessionEnded?.();
            this.stop();
          } else {
            void this.connect();
          }
        });
        return;
      }
      this.schedule(typeof navigator !== "undefined" && navigator.onLine === false ? "offline" : "reconnecting");
    };

    ws.onerror = () => {
      // onclose follows and decides what to do.
    };
  }
}

async function defaultTicket(): Promise<string> {
  const r = await api.post<{ ticket: string; expires_in: number }>("/auth/ws-ticket");
  return r.ticket;
}

export function wsUrl(): string {
  const configured = process.env.NEXT_PUBLIC_WS_URL;
  if (configured) return configured;
  return "ws://127.0.0.1:8000/api/v1/ws";
}
