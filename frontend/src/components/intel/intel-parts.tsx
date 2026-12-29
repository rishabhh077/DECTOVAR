"use client";

import { ExternalLink, RefreshCw } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { StatusDot, type Health } from "@/components/ui/status";
import { useToast } from "@/components/ui/toast";
import { toProblem } from "@/lib/api/client";
import { endpoints } from "@/lib/api/endpoints";
import type { IpReport, Provider } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatCount, formatDateTime, formatInt, formatRelative } from "@/lib/format";

type State = Provider["state"];

export const PROVIDER_STATE: Record<State, { health: Health; label: string }> = {
  ok: { health: "operational", label: "Current" },
  stale: { health: "degraded", label: "Stale" },
  error: { health: "offline", label: "Last sync failed" },
  unconfigured: { health: "idle", label: "Not configured" },
  never_synced: { health: "idle", label: "Not downloaded yet" },
};

type Verdict = IpReport["verdict"];

/** The verdict in words. "no_match" is never "safe": the lists only know what they list. */
export const VERDICT: Record<Verdict, { label: string; detail: string; tone: string }> = {
  malicious: { label: "Listed as malicious", detail: "At least one source lists this address as malicious.", tone: "border-[oklch(0.66_0.215_22/0.5)] bg-[oklch(0.66_0.215_22/0.1)] text-[oklch(0.84_0.1_22)]" },
  suspicious: { label: "Suspicious", detail: "A source reports abuse from this address, below its malicious threshold.", tone: "border-[oklch(0.72_0.18_45/0.45)] bg-[oklch(0.72_0.18_45/0.1)] text-[oklch(0.86_0.1_45)]" },
  no_match: {
    label: "No match",
    detail: "No source that answered lists this address. That is not a verdict that it is safe: the lists only know what they list.",
    tone: "border-line-strong bg-raised text-ink",
  },
  unavailable: { label: "No source could answer", detail: "Every source is unconfigured, not downloaded yet, or failing, so nothing was checked.", tone: "border-line-strong bg-sunken text-ink-2" },
};

/** "DROP list © The Spamhaus Project SLU, data of 29 Dec 2026, 13:00 UTC", or why there is no date yet. */
export function creditLine(p: Pick<Provider, "name" | "attribution" | "data_as_of" | "last_success_at" | "state">): string {
  const who = p.attribution ?? p.name;
  const when = p.data_as_of ?? p.last_success_at;
  if (when) return `${who}, data of ${formatDateTime(when, { seconds: false })}`;
  return `${who}; ${p.state === "unconfigured" ? "not configured" : "not downloaded yet"}`;
}

export function ProviderCard({ p, canSync, onSynced }: { p: Provider; canSync: boolean; onSynced: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const st = PROVIDER_STATE[p.state];
  return (
    <article className="flex flex-col rounded-md border border-line bg-sunken p-4" aria-labelledby={`prov-${p.id}`}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 id={`prov-${p.id}`} className="text-[14px] leading-5 font-medium text-ink">
            {p.name}
          </h3>
          <p className="mt-0.5 text-[12px] text-ink-3">{p.kind === "feed" ? "Downloaded list" : "Looked up one address at a time"}</p>
        </div>
        <StatusDot state={st.health} label={st.label} className="shrink-0 text-[12.5px]" />
      </div>
      <dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1.5 text-[12.5px]">
        {p.kind === "feed" ? (
          <>
            <dt className="text-ink-3">Indicators</dt>
            <dd className="font-mono text-ink tabular-nums">{p.indicators == null ? "–" : formatInt(p.indicators)}</dd>
          </>
        ) : null}
        <dt className="text-ink-3">Data of</dt>
        <dd className="text-ink-2">{p.data_as_of ? formatDateTime(p.data_as_of, { seconds: false }) : "–"}</dd>
        <dt className="text-ink-3">Last download</dt>
        <dd className="text-ink-2" title={p.last_success_at ? formatDateTime(p.last_success_at) : undefined}>
          {p.last_success_at ? formatRelative(p.last_success_at) : "never"}
        </dd>
        <dt className="text-ink-3">Stale after</dt>
        <dd className="text-ink-2">{p.stale_after_hours} h</dd>
      </dl>
      {p.last_error ? <p className="mt-2 text-[12.5px] leading-5 break-words text-[oklch(0.82_0.11_22)]">{p.last_error}</p> : null}
      {p.state === "unconfigured" && p.kind === "lookup" ? (
        <p className="mt-2 text-[12.5px] leading-5 text-ink-3">An admin sets its API key on the server to enable lookups. Internal addresses are never sent.</p>
      ) : null}
      <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-3">
        <a href={p.homepage} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-[12.5px] text-cyan hover:underline">
          Source
          <ExternalLink className="size-3" aria-hidden />
          <span className="sr-only">(opens {p.name} in a new tab)</span>
        </a>
        {canSync && p.kind === "feed" ? (
          <Button
            size="sm"
            variant="quiet"
            loading={busy}
            icon={<RefreshCw className="size-3.5" aria-hidden />}
            aria-label={`Sync now: ${p.name}`}
            onClick={async () => {
              setBusy(true);
              try {
                const r = await endpoints.syncProvider(p.id);
                if (r.last_error) toast.push({ tone: "error", title: "The download failed", body: `${r.last_error} The previous indicators are kept.` });
                else toast.push({ tone: "success", title: formatCount(r.indicators ?? 0, "indicator"), body: creditLine(r) });
                onSynced();
              } catch (e) {
                toast.push({ tone: "error", title: "Not synced", body: toProblem(e).message });
              } finally {
                setBusy(false);
              }
            }}
          >
            Sync now
          </Button>
        ) : null}
      </div>
    </article>
  );
}

export function VerdictBanner({ verdict, internal }: { verdict: Verdict; internal: boolean }) {
  const v = VERDICT[verdict];
  return (
    <div className={cn("rounded-md border px-4 py-3", v.tone)} role="status">
      <p className="text-[15px] font-semibold">{internal ? "Internal address" : v.label}</p>
      <p className="mt-0.5 text-[13px] leading-5 opacity-90">
        {internal ? "Internal addresses are never sent to a provider, so no list was checked. Activity below is from your own telemetry." : v.detail}
      </p>
    </div>
  );
}
