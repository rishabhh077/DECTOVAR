import { describe, expect, it } from "vitest";
import { layoutTopology } from "./topology";

const node = (id: string, kind: "internal" | "external", bytes = 1) => ({ id, ip: id, label: null, kind, asset_id: null, flows: 1, bytes, open_alerts: 0, risk_score: 0 });
const edge = (s: string, t: string) => ({ id: `${s}->${t}`, source: s, target: t, flows: 1, bytes: 1, protocols: ["tcp" as const], max_severity: null });

describe("layoutTopology", () => {
  it("is deterministic and places every node", () => {
    const nodes = [node("a", "internal", 5), node("b", "internal", 3), node("x", "external"), node("y", "external")];
    const edges = [edge("a", "x"), edge("b", "y")];
    const one = layoutTopology(nodes, edges);
    expect(one.size).toBe(4);
    expect(layoutTopology(nodes, edges)).toEqual(one);
  });

  it("puts externals outside internal hosts", () => {
    const nodes = [node("a", "internal"), node("b", "internal"), node("c", "internal"), node("x", "external"), node("y", "external")];
    const pos = layoutTopology(nodes, [edge("a", "x"), edge("b", "y")]);
    const r = (id: string) => Math.hypot(pos.get(id)!.x, pos.get(id)!.y);
    expect(Math.min(r("x"), r("y"))).toBeGreaterThan(Math.max(r("a"), r("b"), r("c")));
  });

  it("places an external near the host it talks to", () => {
    const ws = Array.from({ length: 8 }, (_, i) => node(`w${i}`, "internal"));
    const ext = Array.from({ length: 8 }, (_, i) => node(`e${i}`, "external"));
    const pos = layoutTopology([...ws, ...ext], ws.map((w, i) => edge(w.id, `e${i}`)));
    const ang = (id: string) => Math.atan2(pos.get(id)!.y, pos.get(id)!.x);
    for (let i = 0; i < 8; i++) {
      const d = Math.abs(Math.atan2(Math.sin(ang(`w${i}`) - ang(`e${i}`)), Math.cos(ang(`w${i}`) - ang(`e${i}`))));
      expect(d).toBeLessThan(0.3);
    }
  });
});
