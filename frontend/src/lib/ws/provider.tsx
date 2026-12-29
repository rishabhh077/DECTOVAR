"use client";

import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { LiveSocket, wsUrl, type Envelope, type SocketState } from "./socket";

interface LiveApi {
  state: SocketState;
  /** Increments on every resync; put it in a fetch effect's deps to refetch. */
  epoch: number;
  subscribe: (type: string, fn: (m: Envelope) => void) => () => void;
}

const Ctx = createContext<LiveApi | null>(null);

export function useLive(): LiveApi {
  const v = useContext(Ctx);
  if (!v) throw new Error("useLive outside LiveProvider");
  return v;
}

/** Subscribe to one message type for the life of the component. */
export function useLiveMessage(type: string, fn: (m: Envelope) => void): void {
  const { subscribe } = useLive();
  const ref = useRef(fn);
  useEffect(() => {
    ref.current = fn;
  });
  useEffect(() => subscribe(type, (m) => ref.current(m)), [subscribe, type]);
}

export function LiveProvider({ enabled, onSessionEnded, children }: { enabled: boolean; onSessionEnded: () => void; children: ReactNode }) {
  const [socket] = useState(() => new LiveSocket({ url: wsUrl() }));
  const [state, setState] = useState<SocketState>("idle");
  const [epoch, setEpoch] = useState(0);

  useEffect(() => socket.setSessionEndedHandler(onSessionEnded), [socket, onSessionEnded]);

  useEffect(() => {
    const offState = socket.onState(setState);
    const offResync = socket.onResync(() => setEpoch((e) => e + 1));
    return () => {
      offState();
      offResync();
    };
  }, [socket]);

  useEffect(() => {
    if (!enabled) return;
    socket.start();
    return () => socket.stop();
  }, [enabled, socket]);

  const [api] = useState<Pick<LiveApi, "subscribe">>(() => ({ subscribe: (t, fn) => socket.on(t, fn) }));

  return <Ctx.Provider value={{ state, epoch, subscribe: api.subscribe }}>{children}</Ctx.Provider>;
}
