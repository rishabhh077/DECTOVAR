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

  it("puts every external host to the right of every internal host", () => {
    const nodes = [node("a", "internal"), node("b", "internal"), node("c", "internal"), node("x", "external"), node("y", "external")];
    const pos = layoutTopology(nodes, [edge("a", "x"), edge("b", "y")]);
    const x = (id: string) => pos.get(id)!.x;
    expect(Math.min(x("x"), x("y"))).toBeGreaterThan(Math.max(x("a"), x("b"), x("c")));
  });

  it("puts servers at the core, inside the ring of other hosts", () => {
    const ws = Array.from({ length: 6 }, (_, i) => node(`w${i}`, "internal"));
    const srv = node("s", "internal", 99);
    const pos = layoutTopology([srv, ...ws], ws.map((w) => edge(w.id, "s")));
    const cx = pos.get("s")!.x;
    for (const w of ws) expect(Math.abs(pos.get(w.id)!.x - cx) + Math.abs(pos.get(w.id)!.y)).toBeGreaterThan(100);
  });

  it("orders externals by the height of the hosts they talk to", () => {
    const ws = Array.from({ length: 8 }, (_, i) => node(`w${i}`, "internal"));
    const ext = Array.from({ length: 8 }, (_, i) => node(`e${i}`, "external"));
    const pos = layoutTopology([...ws, ...ext], ws.map((w, i) => edge(w.id, `e${i}`)));
    const byHost = [...ws].sort((a, b) => pos.get(a.id)!.y - pos.get(b.id)!.y).map((w) => w.id.slice(1));
    const byExt = [...ext].sort((a, b) => pos.get(a.id)!.y - pos.get(b.id)!.y).map((e) => e.id.slice(1));
    expect(byExt).toEqual(byHost);
  });
});
