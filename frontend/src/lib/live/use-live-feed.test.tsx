import { act, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { useLiveFeed } from "./use-live-feed";

type R = { id: string };
let frames: FrameRequestCallback[] = [];
const runFrame = () => act(() => {
  const f = frames;
  frames = [];
  f.forEach((cb) => cb(0));
});

beforeEach(() => {
  frames = [];
  vi.stubGlobal("requestAnimationFrame", (cb: FrameRequestCallback) => frames.push(cb));
  vi.stubGlobal("cancelAnimationFrame", () => {});
});
afterEach(() => vi.unstubAllGlobals());

describe("useLiveFeed", () => {
  it("applies a burst of pushes in one frame and one render", () => {
    let renders = 0;
    const { result } = renderHook(() => {
      renders++;
      return useLiveFeed<R>(10, (r) => r.id);
    });
    const before = renders;
    act(() => {
      for (let i = 0; i < 40; i++) result.current.push([{ id: `r${i}` }]);
    });
    expect(frames).toHaveLength(1);
    expect(result.current.rows).toHaveLength(0);
    runFrame();
    expect(renders - before).toBe(1);
    expect(result.current.rows).toHaveLength(10);
    expect((result.current.rows[0] as R).id).toBe("r39");
  });

  it("holds items while paused and shows them on resume", () => {
    const { result } = renderHook(() => useLiveFeed<R>(3, (r) => r.id));
    act(() => result.current.setPaused(true));
    act(() => result.current.push([{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }]));
    runFrame();
    expect(result.current.rows).toHaveLength(0);
    expect(result.current.waiting).toBe(3);
    expect(result.current.missed).toBe(1);
    act(() => result.current.setPaused(false));
    expect(result.current.rows.map((r) => (r as R).id)).toEqual(["d", "c", "b"]);
    expect(result.current.waiting).toBe(0);
  });
});
