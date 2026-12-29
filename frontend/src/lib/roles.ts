import type { Role } from "./domain";

/**
 * Role gating, from docs/CONTRACT.md "Roles". The server enforces these; the UI hides
 * controls a role cannot use and explains why when a refused action is reached anyway.
 *
 * viewer  reads.
 * analyst also triages alerts and incidents, starts runs, proposes actions, creates reports.
 * admin   also approves actions, edits rules, manages sensors and users, reads the audit log.
 */
export type Capability =
  | "read"
  | "triage" // alert status, notes, escalate; incident status, notes, assign
  | "runs" // start, stop, delete simulation and replay runs
  | "propose_action"
  | "complete_action"
  | "create_report"
  | "approve_action"
  | "edit_rules"
  | "sync_intel"
  | "manage_sensors"
  | "manage_users"
  | "read_audit";

const RANK: Record<Role, number> = { viewer: 0, analyst: 1, admin: 2 };

const MIN_ROLE: Record<Capability, Role> = {
  read: "viewer",
  triage: "analyst",
  runs: "analyst",
  propose_action: "analyst",
  complete_action: "analyst",
  create_report: "analyst",
  approve_action: "admin",
  edit_rules: "admin",
  sync_intel: "admin",
  manage_sensors: "admin",
  manage_users: "admin",
  read_audit: "admin",
};

export function can(role: Role | null | undefined, capability: Capability): boolean {
  if (!role) return false;
  return RANK[role] >= RANK[MIN_ROLE[capability]];
}

export function requiredRole(capability: Capability): Role {
  return MIN_ROLE[capability];
}

const ROLE_NAME: Record<Role, string> = { viewer: "Viewer", analyst: "Analyst", admin: "Admin" };

export function roleName(role: Role): string {
  return ROLE_NAME[role];
}

/** Plain-language reason shown next to a control the current role cannot use. */
export function refusalReason(capability: Capability): string {
  const r = MIN_ROLE[capability];
  return r === "admin" ? "Requires the admin role." : "Requires the analyst or admin role.";
}
