/**
 * `seq` bookkeeping for one connection (CONTRACT: hello is seq 1, +1 per message).
 * Pure so it can be unit-tested. Any gap means messages were lost: the caller refetches
 * over REST, which is the source of truth.
 */
export type SeqVerdict = "ok" | "gap" | "stale";

export interface SeqState {
  last: number; // 0 before hello
}

export function initialSeq(): SeqState {
  return { last: 0 };
}

export function checkSeq(state: SeqState, seq: number): { state: SeqState; verdict: SeqVerdict } {
  if (!Number.isInteger(seq) || seq < 1) return { state, verdict: "stale" };
  if (seq <= state.last) return { state, verdict: "stale" }; // duplicate or reordered: ignore
  const verdict: SeqVerdict = seq === state.last + 1 ? "ok" : "gap";
  return { state: { last: seq }, verdict };
}

/** Exponential backoff with full jitter, capped. attempt starts at 0. */
export function backoffMs(attempt: number, rand: () => number = Math.random, baseMs = 800, capMs = 30_000): number {
  const ceiling = Math.min(capMs, baseMs * 2 ** Math.min(attempt, 10));
  return Math.round(ceiling / 2 + rand() * (ceiling / 2));
}
