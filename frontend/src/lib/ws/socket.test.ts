import { describe, expect, it, vi } from "vitest";
import { backoffMs, checkSeq, initialSeq } from "./sequencer";
import { LiveSocket, type Envelope } from "./socket";

describe("seq bookkeeping", () => {
  it("accepts hello as seq 1 and consecutive messages", () => {
    let s = initialSeq();
    for (const n of [1, 2, 3]) {
      const r = checkSeq(s, n);
      expect(r.verdict).toBe("ok");
      s = r.state;
    }
  });
  it("flags a gap and moves on from the new seq", () => {
    const r = checkSeq({ last: 3 }, 6);
    expect(r).toEqual({ state: { last: 6 }, verdict: "gap" });
  });
  it("ignores duplicates, reordering and junk", () => {
    expect(checkSeq({ last: 5 }, 5).verdict).toBe("stale");
    expect(checkSeq({ last: 5 }, 2).verdict).toBe("stale");
    expect(checkSeq({ last: 5 }, 0).verdict).toBe("stale");
    expect(checkSeq({ last: 5 }, 1.5).verdict).toBe("stale");
  });
  it("backs off exponentially with a cap", () => {
    const mid = () => 0.5;
    expect(backoffMs(0, mid)).toBe(600);
    expect(backoffMs(3, mid)).toBe(4800);
    expect(backoffMs(20, mid)).toBe(22500);
    expect(backoffMs(20, () => 1)).toBe(30000);
  });
});

/** Minimal WebSocket double driven by the test. */
class FakeWS {
  static instances: FakeWS[] = [];
  url: string;
  readyState = 0;
  sent: string[] = [];
  onopen: (() => void) | null = null;
  onmessage: ((e: { data: string }) => void) | null = null;
  onclose: ((e: { code: number }) => void) | null = null;
  onerror: (() => void) | null = null;
  constructor(url: string) {
    this.url = url;
    FakeWS.instances.push(this);
  }
  send(s: string) {
    this.sent.push(s);
  }
  close() {
    this.readyState = 3;
  }
  open() {
    this.readyState = 1;
    this.onopen?.();
  }
  msg(type: string, seq: number, data: unknown = {}) {
    this.onmessage?.({ data: JSON.stringify({ type, seq, ts: "2026-12-29T00:00:00.000Z", data }) });
  }
  drop(code: number) {
    this.readyState = 3;
    this.onclose?.({ code });
  }
}

function setup(over: Partial<ConstructorParameters<typeof LiveSocket>[0]> = {}) {
  FakeWS.instances = [];
  const timers: (() => void)[] = [];
  const ended = vi.fn();
  let ticket = 0;
  const sock = new LiveSocket({
    url: "ws://test/api/v1/ws",
    getTicket: async () => `t${++ticket}`,
    refresh: async () => true,
    onSessionEnded: ended,
    WebSocketImpl: FakeWS as unknown as typeof WebSocket,
    setTimeoutImpl: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimeoutImpl: () => {},
    random: () => 0.5,
    ...over,
  });
  const resyncs: string[] = [];
  sock.onResync((r) => resyncs.push(r));
  const flush = () => new Promise((r) => setTimeout(r, 0));
  const runTimers = async () => {
    while (timers.length) timers.shift()!();
    await flush();
  };
  return { sock, ended, resyncs, flush, runTimers, ws: () => FakeWS.instances[FakeWS.instances.length - 1] };
}

describe("LiveSocket", () => {
  it("connects with a ticket, answers pings and delivers messages", async () => {
    const { sock, flush, ws } = setup();
    const got: Envelope[] = [];
    sock.on("alert.created", (m) => got.push(m));
    sock.start();
    await flush();
    expect(ws().url).toBe("ws://test/api/v1/ws?ticket=t1");
    ws().open();
    expect(sock.state).toBe("open");
    ws().msg("hello", 1);
    ws().msg("ping", 2);
    ws().msg("alert.created", 3, { id: "a1" });
    expect(ws().sent).toEqual([JSON.stringify({ type: "pong" })]);
    expect(got.map((m) => (m.data as { id: string }).id)).toEqual(["a1"]);
  });

  it("resyncs over REST on a seq gap", async () => {
    const { sock, flush, ws, resyncs } = setup();
    sock.start();
    await flush();
    ws().open();
    ws().msg("hello", 1);
    ws().msg("stats", 2);
    expect(resyncs).toEqual([]);
    ws().msg("stats", 5);
    expect(resyncs).toEqual(["gap"]);
  });

  it("does not resync on the first connect, but does after every reconnect", async () => {
    const { sock, flush, ws, resyncs, runTimers } = setup();
    sock.start();
    await flush();
    ws().open();
    expect(resyncs).toEqual([]);
    ws().drop(1006);
    expect(sock.state).toBe("reconnecting");
    await runTimers();
    expect(ws().url).toBe("ws://test/api/v1/ws?ticket=t2");
    ws().open();
    expect(resyncs).toEqual(["reconnect"]);
    // seq restarts per connection
    ws().msg("hello", 1);
    expect(resyncs).toEqual(["reconnect"]);
  });

  it("reconnects and resyncs after 4408 (client too slow)", async () => {
    const { sock, flush, ws, resyncs, runTimers } = setup();
    sock.start();
    await flush();
    ws().open();
    ws().drop(4408);
    await runTimers();
    ws().open();
    expect(resyncs).toEqual(["reconnect"]);
  });

  it("on 4401 refreshes once and reconnects", async () => {
    const refresh = vi.fn(async () => true);
    const { sock, flush, ws, ended } = setup({ refresh });
    sock.start();
    await flush();
    ws().open();
    ws().drop(4401);
    await flush();
    await flush();
    expect(refresh).toHaveBeenCalledTimes(1);
    expect(FakeWS.instances).toHaveLength(2);
    expect(ended).not.toHaveBeenCalled();
  });

  it("on 4401 ends the session when refresh fails", async () => {
    const { sock, flush, ws, ended } = setup({ refresh: async () => false });
    sock.start();
    await flush();
    ws().open();
    ws().drop(4401);
    await flush();
    expect(ended).toHaveBeenCalledTimes(1);
    expect(sock.state).toBe("idle");
  });

  it("ends the session when the ticket request is 401", async () => {
    const { sock, flush, ended } = setup({
      getTicket: async () => {
        throw Object.assign(new Error("x"), { status: 401 });
      },
    });
    sock.start();
    await flush();
    expect(ended).toHaveBeenCalledTimes(1);
    expect(FakeWS.instances).toHaveLength(0);
  });

  it("stops retrying on 4403 (origin refused)", async () => {
    const { sock, flush, ws, runTimers } = setup();
    sock.start();
    await flush();
    ws().open();
    ws().drop(4403);
    expect(sock.state).toBe("refused");
    await runTimers();
    expect(FakeWS.instances).toHaveLength(1);
  });

  it("stop() closes without reconnecting", async () => {
    const { sock, flush, ws, runTimers } = setup();
    sock.start();
    await flush();
    ws().open();
    sock.stop();
    ws().drop(1000);
    await runTimers();
    expect(FakeWS.instances).toHaveLength(1);
    expect(sock.state).toBe("idle");
  });
});
