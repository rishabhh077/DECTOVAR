"use client";

import { ChevronDown } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Button } from "@/components/ui/button";
import { Field, Input, Select, Textarea, useFieldId } from "@/components/ui/field";
import { SeverityBadge } from "@/components/ui/severity";
import { useToast } from "@/components/ui/toast";
import { isApiError, toProblem } from "@/lib/api/client";
import { endpoints } from "@/lib/api/endpoints";
import type { Rule } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { SEVERITIES, SEVERITY_LABEL } from "@/lib/domain";
import { formatCount, formatInt, formatRelative } from "@/lib/format";
import { allowlistNote, draftOf, rulePatch, type RuleDraft } from "./logic";

function paramText(r: Rule) {
  return r.params.map((p) => `${p.label} ${formatInt(p.value)}${p.unit ? ` ${p.unit}` : ""}`).join(" · ");
}

/** On in settings is not the same as able to fire: PHANTOM's rule needs a trained model. */
export function ruleRunState(r: Pick<Rule, "id" | "enabled">, modelReady: boolean | null): { label: string; live: boolean } {
  if (!r.enabled) return { label: "Off", live: false };
  if (r.id.startsWith("phantom.") && modelReady === false) return { label: "On, but waiting for a trained model", live: false };
  return { label: "On", live: true };
}

export function RuleRow({ rule: r, canEdit, onSaved, modelReady = null }: { rule: Rule; canEdit: boolean; onSaved: (r: Rule) => void; modelReady?: boolean | null }) {
  const [open, setOpen] = useState(false);
  const run = ruleRunState(r, modelReady);
  const bodyId = useFieldId("rule-body");
  return (
    <li className="rounded-md border border-line bg-sunken">
      <button type="button" aria-expanded={open} aria-controls={bodyId} onClick={() => setOpen((v) => !v)} className="flex w-full items-start gap-3 px-4 py-3 text-left">
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2">
            <span className="text-[14px] font-medium text-ink">{r.name}</span>
            <span
              className={cn(
                "rounded-sm border px-1.5 text-[11.5px] leading-5",
                run.live ? "border-[oklch(0.76_0.15_162/0.45)] text-emerald" : r.enabled ? "border-[oklch(0.8_0.15_72/0.4)] text-sev-medium" : "border-line-strong text-ink-3",
              )}
            >
              {run.label}
            </span>
          </span>
          <span className="mt-0.5 block font-mono text-[11.5px] text-ink-3">{r.id}</span>
          <span className="mt-1 block text-[12.5px] text-ink-2">{paramText(r) || "No parameters"}</span>
        </span>
        <span className="flex shrink-0 flex-col items-end gap-1.5">
          <SeverityBadge severity={r.severity} />
          <span className="text-[12px] whitespace-nowrap text-ink-3">
            {formatCount(r.alerts_24h, "alert")} in 24 h{r.false_positives_24h ? `, ${formatInt(r.false_positives_24h)} false` : ""}
          </span>
        </span>
        <ChevronDown className={cn("mt-1 size-4 shrink-0 text-ink-3 transition-transform", open && "rotate-180")} aria-hidden />
      </button>
      {open ? (
        <div id={bodyId} className="border-t border-line px-4 py-4">
          <p className="max-w-[80ch] text-[13px] leading-6 text-ink-2">{r.description}</p>
          {r.mitre ? (
            <p className="mt-1.5 text-[12.5px] text-ink-3">
              MITRE ATT&amp;CK {r.mitre.tactic}: <span className="font-mono text-ink-2">{r.mitre.technique_id}</span> {r.mitre.technique}
            </p>
          ) : null}
          <p className="mt-1.5 text-[12px] text-ink-3">
            {r.updated_at ? `Changed ${formatRelative(r.updated_at)}.` : "Default settings."} Changes apply without a restart.
          </p>
          {r.enabled && !run.live ? (
            <p className="mt-1.5 text-[12.5px] text-sev-medium">It can&apos;t raise alerts until the model is trained; see AI Analysis.</p>
          ) : null}
          {canEdit ? (
            <RuleForm rule={r} onSaved={onSaved} />
          ) : (
            <div className="mt-3 space-y-1.5 text-[13px]">
              <p className="text-ink-2">
                Allowlist: {r.allowlist.length ? <span className="font-mono">{r.allowlist.join(", ")}</span> : <span className="text-ink-3">empty</span>}
              </p>
              <p className="text-[12.5px] text-ink-3">{allowlistNote(r.id)}</p>
              <p className="text-[12.5px] text-ink-3">Only an admin can change rules.</p>
            </div>
          )}
        </div>
      ) : null}
    </li>
  );
}

function RuleForm({ rule: r, onSaved }: { rule: Rule; onSaved: (r: Rule) => void }) {
  const toast = useToast();
  const [d, setD] = useState<RuleDraft>(() => draftOf(r));
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ids = { sev: useFieldId("sev"), al: useFieldId("allow"), on: useFieldId("on") };
  const base = useFieldId("param");

  async function save(e: FormEvent) {
    e.preventDefault();
    const res = rulePatch(r, d);
    if (!res.ok) return setError(res.error);
    if (!res.changed) return setError("Nothing has changed.");
    setBusy(true);
    setError(null);
    try {
      const saved = await endpoints.patchRule(r.id, res.patch);
      setD(draftOf(saved));
      onSaved(saved);
      toast.push({ tone: "success", title: "Rule saved", body: `${saved.name}. It applies to new events now.` });
    } catch (err) {
      setError(isApiError(err) && err.status === 403 ? "Only an admin can change rules." : toProblem(err).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={save} noValidate className="mt-4 space-y-4">
      <div className="flex flex-wrap items-end gap-4">
        <label htmlFor={ids.on} className="flex h-10 cursor-pointer items-center gap-2.5 rounded-md border border-line bg-raised px-3 text-[13px] text-ink">
          <input id={ids.on} type="checkbox" checked={d.enabled} onChange={(e) => setD({ ...d, enabled: e.target.checked })} className="size-4 accent-[var(--dv-emerald)]" />
          Rule is on
        </label>
        <Field label="Severity" htmlFor={ids.sev} className="w-44">
          <Select id={ids.sev} value={d.severity} onChange={(e) => setD({ ...d, severity: e.target.value as Rule["severity"] })}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {SEVERITY_LABEL[s]}
              </option>
            ))}
          </Select>
        </Field>
      </div>
      {r.params.length ? (
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {r.params.map((p) => (
            <Field key={p.key} label={`${p.label}${p.unit ? ` (${p.unit})` : ""}`} htmlFor={`${base}-${p.key}`} hint={`${formatInt(p.min)} to ${formatInt(p.max)}`}>
              <Input
                id={`${base}-${p.key}`}
                type="number"
                inputMode="decimal"
                min={p.min}
                max={p.max}
                step="any"
                value={d.params[p.key] ?? ""}
                onChange={(e) => setD({ ...d, params: { ...d.params, [p.key]: e.target.value } })}
                className="font-mono"
              />
            </Field>
          ))}
        </div>
      ) : null}
      <Field label="Allowlist" htmlFor={ids.al} hint={`One address or CIDR range per line. ${allowlistNote(r.id)}`}>
        <Textarea id={ids.al} rows={3} value={d.allowlist} onChange={(e) => setD({ ...d, allowlist: e.target.value })} className="font-mono text-[13px]" spellCheck={false} />
      </Field>
      {error ? (
        <p role="alert" className="text-[13px] text-[oklch(0.82_0.11_22)]">
          {error}
        </p>
      ) : null}
      <div className="flex gap-2">
        <Button type="submit" variant="primary" size="sm" loading={busy}>
          Save rule
        </Button>
        <Button type="button" variant="quiet" size="sm" onClick={() => { setD(draftOf(r)); setError(null); }}>
          Undo changes
        </Button>
      </div>
    </form>
  );
}
