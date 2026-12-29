import { describe, expect, it } from "vitest";
import { can, refusalReason, requiredRole, type Capability } from "./roles";

const ALL: Capability[] = [
  "read",
  "triage",
  "runs",
  "propose_action",
  "complete_action",
  "create_report",
  "approve_action",
  "edit_rules",
  "sync_intel",
  "manage_sensors",
  "manage_users",
  "read_audit",
];

describe("role gating", () => {
  it("lets viewers only read", () => {
    expect(ALL.filter((c) => can("viewer", c))).toEqual(["read"]);
  });
  it("lets analysts triage, run, propose and report, but not administer", () => {
    expect(ALL.filter((c) => can("analyst", c))).toEqual([
      "read",
      "triage",
      "runs",
      "propose_action",
      "complete_action",
      "create_report",
    ]);
  });
  it("lets admins do everything", () => {
    expect(ALL.every((c) => can("admin", c))).toBe(true);
  });
  it("refuses everything without a role", () => {
    expect(ALL.some((c) => can(null, c))).toBe(false);
    expect(ALL.some((c) => can(undefined, c))).toBe(false);
  });
  it("explains refusals", () => {
    expect(requiredRole("approve_action")).toBe("admin");
    expect(refusalReason("approve_action")).toBe("Requires the admin role.");
    expect(refusalReason("triage")).toBe("Requires the analyst or admin role.");
  });
});
