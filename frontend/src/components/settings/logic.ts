import type { Rule, RulePatch } from "@/lib/api/types";

/** Which address a rule's allowlist exempts (contract: Alerts, Allowlist). */
export function allowlistNote(ruleId: string): string {
  if (ruleId === "ares.data_exfiltration")
    return "Matches the external destination: uploads to a listed address are not flagged. Never applies to a distributed alert.";
  if (ruleId === "cipher.indicator_match") return "Matches the external address that a list names. Never applies to a distributed alert.";
  return "Exempts the source address: a listed scanner is ignored, but an attack on it is still detected. Never applies to a distributed alert.";
}

const V4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(\/(\d{1,2}))?$/;
const V6 = /^[0-9a-f:]+(\/(\d{1,3}))?$/i;

/** One address or CIDR per line (commas also split). Returns the entries, or the first line that isn't one. */
export function parseAllowlist(text: string): { ok: true; items: string[] } | { ok: false; bad: string } {
  const items = text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean);
  for (const it of items) {
    const m4 = V4.exec(it);
    if (m4) {
      if ([1, 2, 3, 4].some((i) => Number(m4[i]) > 255) || (m4[6] !== undefined && Number(m4[6]) > 32)) return { ok: false, bad: it };
      continue;
    }
    const m6 = V6.exec(it);
    if (m6 && it.includes(":") && (m6[2] === undefined || Number(m6[2]) <= 128)) continue;
    return { ok: false, bad: it };
  }
  return { ok: true, items: [...new Set(items)] };
}

export interface RuleDraft {
  enabled: boolean;
  severity: Rule["severity"];
  params: Record<string, string>;
  allowlist: string;
}

export function draftOf(r: Rule): RuleDraft {
  return { enabled: r.enabled, severity: r.severity, params: Object.fromEntries(r.params.map((p) => [p.key, String(p.value)])), allowlist: r.allowlist.join("\n") };
}

/** Only what changed, validated against each parameter's own range. */
export function rulePatch(r: Rule, d: RuleDraft): { ok: true; patch: RulePatch; changed: boolean } | { ok: false; error: string } {
  const patch: RulePatch = {};
  if (d.enabled !== r.enabled) patch.enabled = d.enabled;
  if (d.severity !== r.severity) patch.severity = d.severity;
  const params: Record<string, number> = {};
  for (const p of r.params) {
    const raw = (d.params[p.key] ?? "").trim();
    const v = Number(raw);
    if (!raw || !Number.isFinite(v)) return { ok: false, error: `${p.label} needs a number.` };
    if (v < p.min || v > p.max) return { ok: false, error: `${p.label} must be between ${p.min} and ${p.max}${p.unit ? ` ${p.unit}` : ""}.` };
    if (v !== p.value) params[p.key] = v;
  }
  if (Object.keys(params).length) patch.params = params;
  const al = parseAllowlist(d.allowlist);
  if (!al.ok) return { ok: false, error: `"${al.bad}" is not an IP address or CIDR range.` };
  const before = [...r.allowlist].sort().join(",");
  if ([...al.items].sort().join(",") !== before) patch.allowlist = al.items;
  return { ok: true, patch, changed: Object.keys(patch).length > 0 };
}

/** Contract: 12 to 128 characters and not the account's email. */
export function passwordProblem(password: string, email: string): string | null {
  if (password.length < 12) return "Use at least 12 characters.";
  if (password.length > 128) return "Use at most 128 characters.";
  if (email && password.trim().toLowerCase() === email.trim().toLowerCase()) return "The password can't be the account's email.";
  return null;
}
