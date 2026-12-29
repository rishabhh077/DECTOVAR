import { describe, expect, it } from "vitest";
import { defaultOrigin } from "./command-screen";

describe("defaultOrigin (contract v1.4: posture is for one origin)", () => {
  it("prefers live whenever the window has live events", () => {
    expect(defaultOrigin({ live: 3, simulation: 900, replay: 10 })).toBe("live");
  });
  it("falls back to simulation, then replay", () => {
    expect(defaultOrigin({ live: 0, simulation: 5, replay: 9 })).toBe("simulation");
    expect(defaultOrigin({ live: 0, simulation: 0, replay: 9 })).toBe("replay");
  });
  it("shows live when nothing has events or the counts are unknown", () => {
    expect(defaultOrigin({ live: 0, simulation: 0, replay: 0 })).toBe("live");
    expect(defaultOrigin(undefined)).toBe("live");
  });
});
