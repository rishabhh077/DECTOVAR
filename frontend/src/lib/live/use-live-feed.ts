"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { hold, mergeNewest, withGap, type FeedRow } from "./feed";

export interface LiveFeed<T> {
  rows: FeedRow<T>[];
  /** Items received while paused and not shown yet. */
  waiting: number;
  /** Items that arrived while paused beyond the cap and were dropped. */
  missed: number;
  paused: boolean;
  setPaused: (p: boolean) => void;
  push: (items: T[]) => void;
  seed: (items: T[]) => void;
  gap: () => void;
  clear: () => void;
}

/**
 * A capped, newest-first list fed by socket messages. Pushes are queued and applied once
 * per animation frame, so a burst of messages costs one render. Pausing freezes the rows
 * and holds new items (up to the cap) until resumed.
 */
export function useLiveFeed<T>(cap: number, key: (t: T) => string): LiveFeed<T> {
  const [rows, setRows] = useState<FeedRow<T>[]>([]);
  const [paused, setPausedState] = useState(false);
  const [waiting, setWaiting] = useState(0);
  const [missed, setMissed] = useState(0);
  const queue = useRef<T[]>([]);
  const held = useRef<T[]>([]);
  const frame = useRef<number | null>(null);
  const pausedRef = useRef(false);
  const keyRef = useRef(key);
  useEffect(() => {
    keyRef.current = key;
  });

  const flush = useCallback(() => {
    frame.current = null;
    const batch = queue.current;
    queue.current = [];
    if (batch.length === 0) return;
    if (pausedRef.current) {
      const r = hold(held.current, batch, cap);
      held.current = r.held;
      setWaiting(r.held.length);
      if (r.overflow) setMissed((m) => m + r.overflow);
      return;
    }
    setRows((prev) => mergeNewest(prev, batch, cap, keyRef.current));
  }, [cap]);

  const push = useCallback(
    (items: T[]) => {
      if (items.length === 0) return;
      for (const i of items) queue.current.push(i);
      if (frame.current === null) frame.current = requestAnimationFrame(flush);
    },
    [flush],
  );

  useEffect(
    () => () => {
      if (frame.current !== null) cancelAnimationFrame(frame.current);
    },
    [],
  );

  const setPaused = useCallback(
    (p: boolean) => {
      pausedRef.current = p;
      setPausedState(p);
      if (!p && held.current.length) {
        const h = held.current;
        held.current = [];
        setWaiting(0);
        setMissed(0);
        setRows((prev) => mergeNewest(prev, h, cap, keyRef.current));
      }
    },
    [cap],
  );

  const seed = useCallback((items: T[]) => setRows((prev) => mergeNewest(prev, [...items].reverse(), cap, keyRef.current)), [cap]);
  const gap = useCallback(() => setRows((prev) => withGap(prev, `gap-${Date.now()}`, new Date().toISOString())), []);
  const clear = useCallback(() => {
    held.current = [];
    queue.current = [];
    setWaiting(0);
    setMissed(0);
    setRows([]);
  }, []);

  return { rows, waiting, missed, paused, setPaused, push, seed, gap, clear };
}
