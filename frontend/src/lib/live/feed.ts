/**
 * Pure helpers for live lists. Socket messages are queued, then applied once per animation
 * frame; the list is newest first and capped, and an update replaces its row in place.
 */
export interface Gap {
  kind: "gap";
  id: string;
  ts: string;
}

export type FeedRow<T> = T | Gap;

export function isGap<T>(r: FeedRow<T>): r is Gap {
  return typeof r === "object" && r !== null && (r as Gap).kind === "gap";
}

/**
 * Merge `incoming` (oldest first, in arrival order) into `rows` (newest first).
 * Rows whose key already exists are replaced where they are; new rows go on top.
 */
export function mergeNewest<T>(rows: FeedRow<T>[], incoming: T[], cap: number, key: (t: T) => string): FeedRow<T>[] {
  if (incoming.length === 0) return rows;
  const latest = new Map<string, T>();
  for (const t of incoming) latest.set(key(t), t);
  const existing = new Set<string>();
  const kept = rows.map((r) => {
    if (isGap(r)) return r;
    const k = key(r);
    existing.add(k);
    return latest.get(k) ?? r;
  });
  const fresh: T[] = [];
  const seen = new Set<string>();
  for (let i = incoming.length - 1; i >= 0; i--) {
    const k = key(incoming[i]);
    if (existing.has(k) || seen.has(k)) continue;
    seen.add(k);
    fresh.push(latest.get(k)!);
  }
  const out = fresh.length ? [...fresh, ...kept] : kept;
  return trim(out, cap);
}

/** Cap data rows (gaps don't count) and drop a gap left at the bottom or doubled up. */
export function trim<T>(rows: FeedRow<T>[], cap: number): FeedRow<T>[] {
  const out: FeedRow<T>[] = [];
  let n = 0;
  for (const r of rows) {
    if (isGap(r)) {
      if (out.length === 0 || isGap(out[out.length - 1])) continue;
      out.push(r);
      continue;
    }
    if (n >= cap) break;
    out.push(r);
    n++;
  }
  while (out.length && isGap(out[out.length - 1])) out.pop();
  return out;
}

/** Mark a reconnect: rows below the marker may be followed by a stretch the client missed. */
export function withGap<T>(rows: FeedRow<T>[], id: string, ts: string): FeedRow<T>[] {
  if (rows.length === 0 || isGap(rows[0])) return rows;
  return [{ kind: "gap", id, ts }, ...rows];
}

/** Items held while paused: keep the newest `cap`, count the rest as overflow. */
export function hold<T>(held: T[], incoming: T[], cap: number): { held: T[]; overflow: number } {
  const all = held.concat(incoming);
  const overflow = Math.max(0, all.length - cap);
  return { held: overflow ? all.slice(overflow) : all, overflow };
}
