import { describe, expect, it } from "vitest";
import { looksLikeIp } from "@/components/screens/intel-screen";
import { creditLine, VERDICT } from "./intel-parts";

describe("intel", () => {
  it("checks an address before it goes in a URL", () => {
    expect(looksLikeIp("198.51.100.66")).toBe(true);
    expect(looksLikeIp(" 10.42.0.10 ")).toBe(true);
    expect(looksLikeIp("2001:db8::1")).toBe(true);
    expect(looksLikeIp("256.1.1.1")).toBe(false);
    expect(looksLikeIp("10.0.0")).toBe(false);
    expect(looksLikeIp("../admin")).toBe(false);
    expect(looksLikeIp("example.com")).toBe(false);
  });
  it("credits the source with the data's date, or says why there is none", () => {
    const base = { name: "Spamhaus DROP (The Spamhaus Project)", attribution: "DROP list © The Spamhaus Project SLU", last_success_at: null };
    expect(creditLine({ ...base, data_as_of: "2026-12-29T13:00:00Z", state: "ok" })).toMatch(/^DROP list © The Spamhaus Project SLU, data of .*2026/);
    expect(creditLine({ ...base, data_as_of: null, state: "never_synced" })).toBe("DROP list © The Spamhaus Project SLU; not downloaded yet");
    expect(creditLine({ ...base, attribution: null, data_as_of: null, state: "unconfigured", name: "AbuseIPDB" })).toBe("AbuseIPDB; not configured");
  });
  it("never calls a non-match safe", () => {
    expect(VERDICT.no_match.label).not.toMatch(/safe|clean/i);
    expect(VERDICT.no_match.detail).toMatch(/not a verdict that it is safe/);
  });
});
