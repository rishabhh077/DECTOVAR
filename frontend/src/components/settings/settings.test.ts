import { describe, expect, it } from "vitest";
import type { Rule } from "@/lib/api/types";
import { auditDetail } from "./admin";
import { ruleRunState } from "./rules";
import { allowlistNote, draftOf, parseAllowlist, passwordProblem, rulePatch } from "./logic";

// Fixture data for unit tests only.
const rule: Rule = {
  id: "ares.port_scan.vertical",
  module: "ares",
  name: "Vertical port scan",
  description: "",
  enabled: true,
  severity: "medium",
  params: [{ key: "distinct_ports", label: "Distinct ports", value: 15, min: 3, max: 10000, unit: "ports" }],
  mitre: null,
  allowlist: ["10.0.0.0/8"],
  alerts_24h: 0,
  false_positives_24h: 0,
  updated_at: "2026-12-29T00:00:00Z",
};

describe("allowlist", () => {
  it("states the direction each rule exempts", () => {
    expect(allowlistNote("ares.port_scan.vertical")).toMatch(/source address/);
    expect(allowlistNote("ares.data_exfiltration")).toMatch(/external destination/);
    expect(allowlistNote("cipher.indicator_match")).toMatch(/external address/);
    for (const id of ["ares.brute_force.auth", "ares.data_exfiltration", "cipher.indicator_match"]) expect(allowlistNote(id)).toMatch(/distributed/);
  });
  it("accepts addresses and CIDRs, one per line, and names the first bad one", () => {
    expect(parseAllowlist("10.0.0.0/8\n 192.0.2.7 ,2001:db8::/32\n\n")).toEqual({ ok: true, items: ["10.0.0.0/8", "192.0.2.7", "2001:db8::/32"] });
    expect(parseAllowlist("10.0.0.0/33")).toEqual({ ok: false, bad: "10.0.0.0/33" });
    expect(parseAllowlist("10.0.0.1\nexample.com")).toEqual({ ok: false, bad: "example.com" });
    expect(parseAllowlist("300.1.1.1")).toEqual({ ok: false, bad: "300.1.1.1" });
  });
});

describe("rule patch", () => {
  it("sends only what changed", () => {
    const d = draftOf(rule);
    expect(rulePatch(rule, d)).toEqual({ ok: true, patch: {}, changed: false });
    const r = rulePatch(rule, { ...d, severity: "high", params: { distinct_ports: "20" }, allowlist: "10.0.0.0/8\n192.0.2.0/24" });
    expect(r).toEqual({ ok: true, changed: true, patch: { severity: "high", params: { distinct_ports: 20 }, allowlist: ["10.0.0.0/8", "192.0.2.0/24"] } });
  });
  it("keeps parameters inside their range", () => {
    const d = draftOf(rule);
    expect(rulePatch(rule, { ...d, params: { distinct_ports: "2" } })).toEqual({ ok: false, error: "Distinct ports must be between 3 and 10000 ports." });
    expect(rulePatch(rule, { ...d, params: { distinct_ports: "" } })).toEqual({ ok: false, error: "Distinct ports needs a number." });
  });
  it("an emptied allowlist is a change", () => {
    expect(rulePatch(rule, { ...draftOf(rule), allowlist: "" })).toEqual({ ok: true, changed: true, patch: { allowlist: [] } });
  });
});

describe("passwords and audit detail", () => {
  it("follows the contract: 12 to 128, not the email", () => {
    expect(passwordProblem("short", "a@b.c")).toMatch(/12/);
    expect(passwordProblem("x".repeat(129), "a@b.c")).toMatch(/128/);
    expect(passwordProblem("Analyst@Example.test", "analyst@example.test")).toMatch(/email/);
    expect(passwordProblem("a long enough passphrase", "a@b.c")).toBeNull();
  });
  it("reads a change as from → to", () => {
    expect(auditDetail({ role: { to: "analyst", from: "viewer" } })).toBe("role: viewer → analyst");
    expect(auditDetail({ assignee: { from: null, to: "Eren" } })).toBe("assignee: none → Eren");
  });
  it("renders detail as plain text", () => {
    expect(auditDetail({ rule: "ares.x", changed: ["severity"], note: null })).toBe('rule: ares.x · changed: ["severity"]');
    expect(auditDetail({ html: "<img src=x onerror=alert(1)>" })).toBe("html: <img src=x onerror=alert(1)>");
  });
});

describe("rule run state", () => {
  it("does not call PHANTOM's rule live without a trained model", () => {
    expect(ruleRunState({ id: "phantom.flow_anomaly", enabled: true }, false)).toEqual({ label: "On, but waiting for a trained model", live: false });
    expect(ruleRunState({ id: "phantom.flow_anomaly", enabled: true }, true)).toEqual({ label: "On", live: true });
    expect(ruleRunState({ id: "ares.connection_rate", enabled: true }, false)).toEqual({ label: "On", live: true });
    expect(ruleRunState({ id: "phantom.flow_anomaly", enabled: false }, false)).toEqual({ label: "Off", live: false });
  });
});
