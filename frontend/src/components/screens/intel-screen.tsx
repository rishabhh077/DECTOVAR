"use client";

import { Search, ShieldQuestion } from "lucide-react";
import Link from "next/link";
import { usePathname, useRouter, useSearchParams } from "next/navigation";
import { useEffect, useState, type FormEvent } from "react";
import { DataTable } from "@/components/charts/chart-frame";
import { IncidentStatusBadge } from "@/components/incidents/status";
import { creditLine, ProviderCard, PROVIDER_STATE, VerdictBanner } from "@/components/intel/intel-parts";
import { Page, PageHeader } from "@/components/shell/page";
import { Button } from "@/components/ui/button";
import { Input, Select } from "@/components/ui/field";
import { OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { RiskScore, SeverityGlyph } from "@/components/ui/severity";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { IpReport } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { cn } from "@/lib/cn";
import { WINDOW_LABEL } from "@/lib/domain";
import { formatCount, formatDate, formatDateTime, formatInt, formatRelative } from "@/lib/format";
import { can } from "@/lib/roles";
import { useSession } from "@/lib/session";
import { OriginControl, WindowControl, originParam, useOriginFilter, useWindowFilter } from "./filters";
import { ScrollRegion } from "@/components/ui/scroll-region";

/** A plausible IPv4 or IPv6 address, checked before it is put in a URL. The API decides the rest. */
export function looksLikeIp(v: string): boolean {
  const s = v.trim();
  if (/^(\d{1,3})(\.\d{1,3}){3}$/.test(s)) return s.split(".").every((o) => Number(o) <= 255);
  return /^[0-9a-f:]+$/i.test(s) && s.includes(":") && s.length <= 39;
}

export function IntelScreen() {
  const { user } = useSession();
  const router = useRouter();
  const pathname = usePathname();
  const params = useSearchParams();
  const ip = params.get("ip") ?? "";
  const [draft, setDraft] = useState(ip);
  const [bad, setBad] = useState(false);
  const [win, setWin] = useWindowFilter("24h");
  const [origin, setOrigin] = useOriginFilter();
  const [indProvider, setIndProvider] = useState("");
  const [indOffset, setIndOffset] = useState(0);
  const [indDraft, setIndDraft] = useState("");
  const [indQ, setIndQ] = useState("");
  useEffect(() => {
    const t = setTimeout(() => {
      setIndQ(indDraft.trim());
      setIndOffset(0);
    }, 300);
    return () => clearTimeout(t);
  }, [indDraft]);

  const providers = useResource("providers", (s) => endpoints.providers(s), { intervalMs: 60_000 });
  const report = useResource(ip ? `ip:${ip}` : null, (s) => endpoints.ipReport(ip, s));
  const matches = useResource(`matches:${win}:${origin}`, (s) => endpoints.intelMatches({ window: win, origin: originParam(origin), limit: 50 }, s));
  const indicators = useResource(`ind:${indQ}:${indProvider}:${indOffset}`, (s) =>
    endpoints.indicators({ q: indQ || undefined, provider_id: indProvider || undefined, limit: 25, offset: indOffset }, s),
  );

  function lookUp(e: FormEvent) {
    e.preventDefault();
    const v = draft.trim();
    if (!looksLikeIp(v)) {
      setBad(true);
      return;
    }
    setBad(false);
    const q = new URLSearchParams(params.toString());
    q.set("ip", v);
    router.replace(`${pathname}?${q.toString()}`, { scroll: false });
  }

  const feeds = providers.data?.items ?? [];
  const canSync = can(user?.role, "sync_intel");

  return (
    <Page>
      <PageHeader
        title="Threat Intelligence"
        description="Public blocklists matched against your traffic, and what each source says about one address. A source that lists nothing has not called anything safe."
      />

      <section aria-labelledby="sources-title" className="mb-5">
        <h2 id="sources-title" className="sr-only">
          Sources
        </h2>
        {providers.status === "loading" ? (
          <Panel className="p-5">
            <SkeletonRows rows={3} />
          </Panel>
        ) : providers.status === "error" && !providers.data ? (
          <ErrorState error={providers.error} onRetry={providers.reload} />
        ) : (
          <div className="grid grid-cols-1 gap-3 md:grid-cols-3">
            {feeds.map((p) => (
              <ProviderCard key={p.id} p={p} canSync={canSync} onSynced={() => { providers.reload(); matches.reload(); indicators.reload(); }} />
            ))}
          </div>
        )}
      </section>

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
        <Panel aria-labelledby="lookup-title">
          <PanelHeader id="lookup-title" title="Look up an address" description="Every source's answer, and what DECTOVAR has seen from it." />
          <PanelBody className="space-y-4">
            <form onSubmit={lookUp} className="flex gap-2" role="search">
              <label className="relative min-w-0 flex-1">
                <span className="sr-only">IP address</span>
                <Search className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-ink-3" aria-hidden />
                <Input
                  value={draft}
                  onChange={(e) => {
                    setDraft(e.target.value);
                    setBad(false);
                  }}
                  placeholder="198.51.100.66"
                  className="pl-9 font-mono"
                  aria-invalid={bad || undefined}
                  inputMode="text"
                  autoComplete="off"
                  spellCheck={false}
                />
              </label>
              <Button type="submit" variant="primary">
                Look up
              </Button>
            </form>
            {bad ? (
              <p role="alert" className="-mt-2 text-[12.5px] text-[oklch(0.82_0.11_22)]">
                That isn&apos;t an IPv4 or IPv6 address.
              </p>
            ) : null}
            {!ip ? (
              <p className="text-[13px] text-ink-3">Enter an address from an alert or a flow. Addresses in the matches list open here too.</p>
            ) : report.status === "loading" ? (
              <SkeletonRows rows={5} />
            ) : report.status === "error" && !report.data ? (
              <ErrorState error={report.error} onRetry={report.reload} />
            ) : report.data ? (
              <IpReportView r={report.data} />
            ) : null}
          </PanelBody>
        </Panel>

        <Panel aria-labelledby="matches-title">
          <PanelHeader
            id="matches-title"
            title="Matches in your traffic"
            description={`Addresses in flows of the last ${WINDOW_LABEL[win]} that a downloaded list names.`}
            actions={
              <div className="flex flex-wrap gap-2">
                <WindowControl value={win} onChange={setWin} />
                <OriginControl value={origin} onChange={setOrigin} />
              </div>
            }
          />
          <PanelBody>
            {matches.status === "loading" ? (
              <SkeletonRows rows={5} />
            ) : matches.status === "error" && !matches.data ? (
              <ErrorState error={matches.error} onRetry={matches.reload} />
            ) : matches.data?.items.length === 0 ? (
              <EmptyState icon={ShieldQuestion} title="No listed address in this window">
                {feeds.some((p) => p.kind === "feed" && p.indicators)
                  ? "None of the addresses seen in flows appears on a downloaded list."
                  : "No list has been downloaded yet, so nothing can match. An admin can sync a source above."}
              </EmptyState>
            ) : (
              <ScrollRegion label="Flow addresses that match an indicator, scrolls sideways" className="overflow-x-auto">
                <DataTable
                  caption="Flow addresses that match an indicator"
                  columns={[
                    { key: "ip", label: "Address" },
                    { key: "ind", label: "Listed as" },
                    { key: "src", label: "Source" },
                    { key: "flows", label: "Flows", align: "right" },
                    { key: "last", label: "Last seen" },
                    { key: "alert", label: "Alert" },
                  ]}
                  rows={(matches.data?.items ?? []).map((m) => ({
                    ip: (
                      <button type="button" className="font-mono text-cyan hover:underline" onClick={() => { setDraft(m.ip); router.replace(`${pathname}?ip=${encodeURIComponent(m.ip)}`, { scroll: false }); }}>
                        {m.ip}
                      </button>
                    ),
                    ind: (
                      <span>
                        <span className="font-mono">{m.indicator.value}</span>
                        {m.indicator.categories.length ? <span className="block text-[12px] text-ink-3">{m.indicator.categories.join(", ")}</span> : null}
                      </span>
                    ),
                    src: feeds.find((p) => p.id === m.indicator.provider_id)?.name ?? m.indicator.provider_id,
                    flows: <span className="font-mono tabular-nums">{formatInt(m.flows)}</span>,
                    last: <span title={formatDateTime(m.last_seen)}>{formatRelative(m.last_seen)}</span>,
                    alert: m.alert_id ? (
                      <Link href={`/alerts/${m.alert_id}`} className="text-cyan hover:underline">
                        Open
                      </Link>
                    ) : (
                      <span className="text-ink-3">none</span>
                    ),
                  }))}
                />
              </ScrollRegion>
            )}
          </PanelBody>
        </Panel>
      </div>

      <Panel aria-labelledby="ind-title" className="mt-5">
        <PanelHeader
          id="ind-title"
          title="Indicators"
          meta={indicators.data ? <span className="text-[12.5px] text-ink-3">{formatInt(indicators.data.total)}</span> : null}
          description="Every address and range the downloaded lists hold."
          actions={
            <div className="flex flex-wrap gap-2">
              <label className="relative">
                <span className="sr-only">Search indicators</span>
                <Input
                  value={indDraft}
                  onChange={(e) => setIndDraft(e.target.value)}
                  placeholder="IP or CIDR prefix"
                  className="h-8 w-48 font-mono text-[13px]"
                />
              </label>
              <label>
                <span className="sr-only">Indicator source</span>
                <Select
                  value={indProvider}
                  onChange={(e) => {
                    setIndProvider(e.target.value);
                    setIndOffset(0);
                  }}
                  className="h-8 w-56 text-[13px]"
                >
                  <option value="">All sources</option>
                  {feeds
                    .filter((p) => p.kind === "feed")
                    .map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name}
                      </option>
                    ))}
                </Select>
              </label>
            </div>
          }
        />
        <PanelBody>
          {indicators.status === "loading" ? (
            <SkeletonRows rows={4} />
          ) : indicators.status === "error" && !indicators.data ? (
            <ErrorState error={indicators.error} onRetry={indicators.reload} />
          ) : indicators.data?.total === 0 ? (
            <p className="text-[13px] text-ink-3">{indQ ? "No indicator starts with that." : "No list has been downloaded yet."}</p>
          ) : (
            <>
              <ScrollRegion label="Indicators from downloaded lists, scrolls sideways" className="overflow-x-auto">
                <DataTable
                  caption="Indicators from downloaded lists"
                  columns={[
                    { key: "v", label: "Indicator" },
                    { key: "t", label: "Type" },
                    { key: "src", label: "Source" },
                    { key: "cat", label: "Categories" },
                    { key: "asof", label: "List date" },
                  ]}
                  rows={(indicators.data?.items ?? []).map((i) => ({
                    v: <span className="font-mono">{i.value}</span>,
                    t: i.type === "cidr" ? "Range" : "Address",
                    src: feeds.find((p) => p.id === i.provider_id)?.name ?? i.provider_id,
                    cat: i.categories.join(", ") || "–",
                    asof: formatDate(i.as_of),
                  }))}
                />
              </ScrollRegion>
              {indicators.data && indicators.data.total > 25 ? (
                <div className="mt-3 flex items-center justify-between gap-3">
                  <Button size="sm" variant="quiet" disabled={indOffset === 0} onClick={() => setIndOffset(Math.max(0, indOffset - 25))}>
                    Previous page
                  </Button>
                  <span className="text-[12.5px] text-ink-3">
                    {formatInt(indOffset + 1)}–{formatInt(Math.min(indOffset + 25, indicators.data.total))} of {formatInt(indicators.data.total)}
                  </span>
                  <Button size="sm" variant="quiet" disabled={indOffset + 25 >= indicators.data.total} onClick={() => setIndOffset(indOffset + 25)}>
                    Next page
                  </Button>
                </div>
              ) : null}
            </>
          )}
        </PanelBody>
      </Panel>

      <footer className="mt-6 border-t border-line pt-4 text-[12.5px] leading-6 text-ink-3" aria-label="Data credits">
        <p className="font-medium text-ink-2">Data credits</p>
        <ul>
          {feeds
            .filter((p) => p.attribution || p.kind === "feed")
            .map((p) => (
              <li key={p.id}>
                <a href={p.homepage} target="_blank" rel="noopener noreferrer" className="hover:text-ink hover:underline">
                  {creditLine(p)}
                </a>
                {p.state === "stale" || p.state === "error" ? <span> · {PROVIDER_STATE[p.state].label.toLowerCase()}</span> : null}
              </li>
            ))}
        </ul>
      </footer>
    </Page>
  );
}

function IpReportView({ r }: { r: IpReport }) {
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <p className="font-mono text-[18px] text-ink">{r.ip}</p>
        <p className="text-[12.5px] text-ink-3">
          {formatCount(r.activity.flows, "flow")} and {formatCount(r.activity.alerts, "alert")}
          {r.activity.last_seen ? `, last seen ${formatRelative(r.activity.last_seen)}` : ""}
        </p>
      </div>
      <VerdictBanner verdict={r.verdict} internal={r.is_internal} />
      {r.is_internal ? null : (
        <table className="w-full border-collapse text-[13px]">
          <caption className="sr-only">What each source says about {r.ip}</caption>
          <thead>
            <tr className="text-left text-[12px] text-ink-3">
              <th scope="col" className="pb-2 font-medium">Source</th>
              <th scope="col" className="pb-2 font-medium">Answer</th>
              <th scope="col" className="hidden pb-2 font-medium whitespace-nowrap sm:table-cell">As of</th>
            </tr>
          </thead>
          <tbody>
            {r.sources.map((s) => (
              <tr key={s.provider_id} className="border-t border-line align-top">
                <th scope="row" className="py-2 pr-3 text-left font-normal text-ink-2">
                  {s.provider}
                </th>
                <td className="py-2 pr-3">
                  <span className={cn("font-medium", s.listed ? "text-[oklch(0.84_0.1_22)]" : "text-ink")}>
                    {s.listed === true ? "Listed" : s.listed === false ? "Not listed" : "No answer"}
                  </span>
                  {s.score != null ? <span className="ml-2 font-mono text-ink-2">score {s.score}</span> : null}
                  {s.categories.length ? <span className="block text-[12px] text-ink-3">{s.categories.join(", ")}</span> : null}
                  {s.detail ? <span className="block text-[12px] leading-5 break-words text-ink-3">{s.detail}</span> : null}
                </td>
                <td className="hidden py-2 text-[12.5px] whitespace-nowrap text-ink-3 sm:table-cell">{s.as_of ? formatDateTime(s.as_of, { seconds: false }) : "–"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {r.related_incidents.length ? (
        <div>
          <h3 className="text-[13px] font-medium text-ink-2">Incidents involving it</h3>
          <ul className="mt-1.5 space-y-1.5">
            {r.related_incidents.slice(0, 5).map((i) => (
              <li key={i.id} className="flex flex-wrap items-center gap-2 text-[13px]">
                <Link href={`/incidents/${i.id}`} className="font-mono font-semibold text-emerald hover:underline">
                  {i.ref}
                </Link>
                <span className="min-w-0 flex-1 truncate text-ink-2">{i.title}</span>
                <IncidentStatusBadge status={i.status} className="h-5 text-[11px]" />
                <OriginStamp origin={i.origin} size="xs" />
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {r.related_alerts.length ? (
        <div>
          <h3 className="text-[13px] font-medium text-ink-2">Recent alerts</h3>
          <ul className="mt-1.5 space-y-1.5">
            {r.related_alerts.slice(0, 6).map((a) => (
              <li key={a.id} className="flex items-center gap-2 text-[13px]">
                <SeverityGlyph severity={a.severity} />
                <Link href={`/alerts/${a.id}`} className="min-w-0 flex-1 truncate text-ink-2 hover:text-cyan">
                  {a.title}
                </Link>
                <OriginStamp origin={a.origin} size="xs" />
                <RiskScore score={a.risk_score} />
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
