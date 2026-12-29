import { describe, expect, it } from "vitest";
import { actionRights } from "./actions";

const admin = { id: "u-admin", role: "admin" as const };
const admin2 = { id: "u-admin-2", role: "admin" as const };
const analyst = { id: "u-analyst", role: "analyst" as const };
const viewer = { id: "u-viewer", role: "viewer" as const };
const act = (o: Partial<{ status: "proposed" | "approved" | "rejected" | "completed"; disruptive: boolean; by: string }>) => ({
  status: o.status ?? "proposed",
  disruptive: o.disruptive ?? false,
  requested_by: { id: o.by ?? "u-analyst", name: "x" },
});

describe("action rights (contract: Incidents and response)", () => {
  it("a requester cannot approve their own disruptive action, and is told why", () => {
    const r = actionRights(act({ disruptive: true, by: admin.id }), admin);
    expect(r.canApprove).toBe(false);
    expect(r.canReject).toBe(true);
    expect(r.approveBlocked).toMatch(/different admin/);
  });
  it("another admin can approve it", () => {
    expect(actionRights(act({ disruptive: true, by: admin.id }), admin2).canApprove).toBe(true);
  });
  it("an admin may approve their own non-disruptive action", () => {
    expect(actionRights(act({ disruptive: false, by: admin.id }), admin).canApprove).toBe(true);
  });
  it("analysts and viewers cannot decide; the reason is given", () => {
    for (const me of [analyst, viewer]) {
      const r = actionRights(act({}), me);
      expect(r.canApprove || r.canReject).toBe(false);
      expect(r.approveBlocked).toMatch(/Only an admin/);
    }
  });
  it("only an approved action can be recorded as carried out, by an analyst or admin", () => {
    expect(actionRights(act({ status: "approved" }), analyst).canComplete).toBe(true);
    expect(actionRights(act({ status: "approved" }), viewer).canComplete).toBe(false);
    expect(actionRights(act({ status: "proposed" }), analyst).canComplete).toBe(false);
    expect(actionRights(act({ status: "completed" }), admin).approveBlocked).toBeNull();
  });
});
