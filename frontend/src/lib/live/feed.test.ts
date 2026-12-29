import { describe, expect, it } from "vitest";
import { hold, isGap, mergeNewest, trim, withGap, type FeedRow } from "./feed";

type R = { id: string; v: number };
const key = (r: R) => r.id;
const ids = (rows: FeedRow<R>[]) => rows.map((r) => (isGap(r) ? "|" : `${r.id}${r.v}`));

describe("live feed", () => {
  it("puts new rows on top, newest first", () => {
    const rows = mergeNewest<R>([], [{ id: "a", v: 1 }, { id: "b", v: 1 }], 10, key);
    expect(ids(rows)).toEqual(["b1", "a1"]);
  });

  it("replaces an updated row in place instead of moving it", () => {
    let rows = mergeNewest<R>([], [{ id: "a", v: 1 }, { id: "b", v: 1 }, { id: "c", v: 1 }], 10, key);
    rows = mergeNewest(rows, [{ id: "b", v: 2 }, { id: "d", v: 1 }], 10, key);
    expect(ids(rows)).toEqual(["d1", "c1", "b2", "a1"]);
  });

  it("keeps the last version when a batch repeats a key", () => {
    const rows = mergeNewest<R>([], [{ id: "a", v: 1 }, { id: "a", v: 2 }], 10, key);
    expect(ids(rows)).toEqual(["a2"]);
  });

  it("caps data rows", () => {
    const many = Array.from({ length: 30 }, (_, i) => ({ id: `r${i}`, v: 0 }));
    const rows = mergeNewest<R>([], many, 25, key);
    expect(rows).toHaveLength(25);
    expect(ids(rows)[0]).toBe("r290");
  });

  it("marks gaps once and drops a gap that falls off the bottom", () => {
    let rows = mergeNewest<R>([], [{ id: "a", v: 1 }], 2, key);
    rows = withGap(rows, "g1", "t");
    rows = withGap(rows, "g2", "t");
    expect(ids(rows)).toEqual(["|", "a1"]);
    rows = mergeNewest(rows, [{ id: "b", v: 1 }, { id: "c", v: 1 }], 2, key);
    expect(ids(rows)).toEqual(["c1", "b1"]);
    expect(trim<R>([{ kind: "gap", id: "x", ts: "t" }], 5)).toEqual([]);
  });

  it("holds the newest items while paused and counts the overflow", () => {
    const r = hold([1, 2, 3], [4, 5, 6], 4);
    expect(r).toEqual({ held: [3, 4, 5, 6], overflow: 2 });
  });
});
