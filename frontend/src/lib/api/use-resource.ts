"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { useLive } from "@/lib/ws/provider";
import { toProblem } from "./client";

export type Resource<T> =
  | { status: "loading"; data: undefined; error: undefined; refreshing: false }
  | { status: "ok"; data: T; error: undefined; refreshing: boolean }
  | { status: "error"; data: T | undefined; error: ReturnType<typeof toProblem>; refreshing: boolean };

/**
 * Fetch a REST resource and keep it current: refetch when `key` changes, on every socket
 * resync (reconnect or seq gap), on `reload()`, and optionally on an interval. Earlier data
 * stays on screen while a refetch runs, so the page never flashes back to a skeleton.
 */
export function useResource<T>(
  key: string | null,
  load: (signal: AbortSignal) => Promise<T>,
  opts: { intervalMs?: number } = {},
): Resource<T> & { reload: () => void } {
  const { epoch } = useLive();
  const [nonce, setNonce] = useState(0);
  const [state, setState] = useState<Resource<T>>({ status: "loading", data: undefined, error: undefined, refreshing: false });
  const loadRef = useRef(load);
  useEffect(() => {
    loadRef.current = load;
  });
  const lastKey = useRef<string | null>(null);

  useEffect(() => {
    if (key == null) return;
    const ctl = new AbortController();
    const keyChanged = lastKey.current !== key;
    lastKey.current = key;
    setState((s) =>
      keyChanged || s.status === "loading"
        ? { status: "loading", data: undefined, error: undefined, refreshing: false }
        : ({ ...s, refreshing: true } as Resource<T>),
    );
    loadRef
      .current(ctl.signal)
      .then((data) => {
        if (!ctl.signal.aborted) setState({ status: "ok", data, error: undefined, refreshing: false });
      })
      .catch((e: unknown) => {
        if (ctl.signal.aborted || (e as Error)?.name === "AbortError") return;
        setState((s) => ({ status: "error", data: keyChanged ? undefined : s.data, error: toProblem(e), refreshing: false }));
      });
    return () => ctl.abort();
  }, [key, epoch, nonce]);

  useEffect(() => {
    if (!opts.intervalMs || key == null) return;
    const id = setInterval(() => {
      if (document.visibilityState === "visible") setNonce((n) => n + 1);
    }, opts.intervalMs);
    return () => clearInterval(id);
  }, [opts.intervalMs, key]);

  const reload = useCallback(() => setNonce((n) => n + 1), []);
  return { ...state, reload };
}
