// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ToastProvider } from "@/components/ui/toast";
import type { ResponseAction } from "@/lib/api/types";
import { ActionCard } from "./actions";

afterEach(cleanup);

// Fixture data for unit tests only; the screen shows what the API returns.
const base: ResponseAction = {
  id: "a1",
  incident_id: "i1",
  incident_ref: "INC-0001",
  origin: "simulation",
  title: "Block 198.51.100.66 at the perimeter firewall",
  rationale: "Source of the brute force.",
  target: "198.51.100.66",
  disruptive: true,
  status: "proposed",
  requested_by: { id: "u1", name: "Demo Analyst" },
  decided_by: null,
  decided_at: null,
  decision_note: null,
  completed_at: null,
  execution: "manual",
  created_at: "2026-12-29T18:00:00Z",
};
const show = (a: Partial<ResponseAction>) =>
  render(
    <ToastProvider>
      <ActionCard action={{ ...base, ...a }} me={null} onChanged={() => {}} />
    </ToastProvider>,
  );

describe("action card origin (contract v1.12)", () => {
  it("stamps an action on a simulated incident", () => {
    show({ origin: "simulation" });
    expect(screen.getByText("simulation", { exact: false }).textContent).toMatch(/simulation/i);
  });
  it("stamps a replayed one", () => {
    show({ origin: "replay" });
    expect(screen.getByText(/replay/i)).toBeTruthy();
  });
  it("adds no stamp for live", () => {
    show({ origin: "live" });
    expect(screen.queryByText(/^(simulation|replay)$/i)).toBeNull();
  });
});
