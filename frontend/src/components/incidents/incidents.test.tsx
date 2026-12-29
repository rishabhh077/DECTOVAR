import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { observationVerdict } from "@/components/evidence/observations";
import type { Alert } from "@/lib/api/types";
import { alertTransitions, incidentTransitions } from "@/lib/domain";
import { StatusMenu } from "./status";
import { progression, timeTicks } from "./timeline";

describe("incident transitions (contract)", () => {
  it("moves forward with skips, and reopens only to investigating", () => {
    expect(incidentTransitions("open")).toEqual(["investigating", "contained", "resolved", "closed"]);
    expect(incidentTransitions("contained")).toEqual(["resolved", "closed"]);
    expect(incidentTransitions("resolved")).toEqual(["investigating", "closed"]);
    expect(incidentTransitions("closed")).toEqual(["investigating"]);
  });
});

describe("alert transitions (contract)", () => {
  it("never offers escalated or the current status", () => {
    expect(alertTransitions("open")).toEqual(["acknowledged", "resolved", "false_positive"]);
    expect(alertTransitions("acknowledged")).toEqual(["resolved", "false_positive"]);
    expect(alertTransitions("escalated")).toEqual(["resolved", "false_positive"]);
    expect(alertTransitions("false_positive")).toEqual(["open"]);
    for (const s of ["open", "acknowledged", "resolved", "false_positive"] as const) expect(alertTransitions(s)).not.toContain("escalated");
  });
});

describe("observation verdict (v1.4)", () => {
  const o = { key: "k", label: "L", unit: null };
  it("uses the stated direction", () => {
    expect(observationVerdict({ ...o, observed: 401, threshold: 15, comparison: "at_least" })).toBe("crossed");
    expect(observationVerdict({ ...o, observed: 3, threshold: 15, comparison: "at_least" })).toBe("within");
    expect(observationVerdict({ ...o, observed: 0.01, threshold: 0.05, comparison: "at_most" })).toBe("crossed");
  });
  it("draws no verdict without a comparison or a numeric threshold", () => {
    expect(observationVerdict({ ...o, observed: 401, threshold: 15 })).toBeNull();
    expect(observationVerdict({ ...o, observed: 401, threshold: null, comparison: null })).toBeNull();
    expect(observationVerdict({ ...o, observed: "ssh", threshold: 15, comparison: "at_least" })).toBeNull();
  });
});

describe("attack progression", () => {
  const a = (id: string, first: string, last: string, risk = 50) => ({ id, first_seen: first, last_seen: last, risk_score: risk }) as Alert;
  it("orders by first seen and spans the whole incident", () => {
    const { spans, t0, t1 } = progression([
      a("b", "2026-12-29T12:36:00Z", "2026-12-29T12:40:00Z"),
      a("a", "2026-12-29T12:35:00Z", "2026-12-29T12:35:30Z"),
    ]);
    expect(spans.map((s) => s.alert.id)).toEqual(["a", "b"]);
    expect(t0).toBe(Date.parse("2026-12-29T12:35:00Z"));
    expect(t1).toBe(Date.parse("2026-12-29T12:40:00Z"));
  });
  it("gives at most six round ticks inside the span", () => {
    const t0 = Date.parse("2026-12-29T12:35:45Z");
    const t1 = Date.parse("2026-12-29T12:41:58Z");
    const ticks = timeTicks(t0, t1);
    expect(ticks.length).toBeGreaterThan(1);
    expect(ticks.length).toBeLessThanOrEqual(6);
    expect(ticks.every((t) => t >= t0 && t <= t1 && t % 60_000 === 0)).toBe(true);
  });
});

describe("StatusMenu", () => {
  afterEach(cleanup);
  it("offers only allowed moves under an accessible name and reports the pick", () => {
    const onPick = vi.fn();
    render(
      <StatusMenu
        current="open"
        currentLabel="Open"
        options={incidentTransitions("open").map((s) => ({ value: s, label: s }))}
        onPick={onPick}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Change status" }));
    const items = screen.getAllByRole("menuitem");
    expect(items.map((i) => i.textContent)).toEqual(["investigating", "contained", "resolved", "closed"]);
    fireEvent.click(screen.getByRole("menuitem", { name: /contained/ }));
    expect(onPick).toHaveBeenCalledWith("contained");
  });
  it("is disabled with the reason for a viewer", () => {
    render(<StatusMenu current="open" currentLabel="Open" options={[]} onPick={() => {}} disabledReason="Requires the analyst or admin role." />);
    expect((screen.getByRole("button", { name: "Change status" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByText("Requires the analyst or admin role.")).toBeTruthy();
  });
});
