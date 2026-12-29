import Link from "next/link";
import { ArrowRight, Ban, Check, FlaskConical } from "lucide-react";
import type { ReactNode } from "react";
import { LogoMark, Wordmark } from "@/components/brand/logo";
import { ButtonLink } from "@/components/ui/button";
import { Exhibit } from "@/components/ui/exhibit";
import { OriginBand, OriginStamp } from "@/components/ui/origin";
import { SeverityBadge } from "@/components/ui/severity";
import { StatusDot } from "@/components/ui/status";
import { SEVERITIES } from "@/lib/domain";
import { HeroIllustration } from "./hero-illustration";
import { Pipeline } from "./pipeline";

const NAV = [
  { href: "#modules", label: "Modules" },
  { href: "#interface", label: "Interface" },
  { href: "#how", label: "How it works" },
  { href: "#architecture", label: "Architecture" },
  { href: "#trust", label: "Security" },
];

function Section({ id, children, className }: { id: string; children: ReactNode; className?: string }) {
  return (
    <section id={id} aria-labelledby={`${id}-title`} className={`scroll-mt-20 ${className ?? ""}`}>
      <div className="mx-auto max-w-[1240px] px-5 sm:px-8">{children}</div>
    </section>
  );
}

/** Captured from the running app (demo account, a Multi-stage simulation run, 29 Dec 2026, build 3208df8). */
const SHOTS = {
  command: { src: "command-centre", w: 2160, h: 1350, alt: "The Command Centre: security posture 88 of 100 for simulation data, open alerts by severity and alerts over time, under a band saying the view contains no live traffic." },
  investigation: { src: "investigation", w: 2160, h: 1350, alt: "Incident INC-0008, stamped SIMULATION: a template summary of six alerts from 198.51.100.66 against 10.42.0.10, why they were grouped, and the attack progression timeline." },
  evidence: { src: "evidence", w: 2160, h: 1350, alt: "A data exfiltration alert, stamped SIMULATION: 650.3 MB sent against a 200 MB threshold, marked Crossed, with the risk score broken into its reasons and the rule's recommendations." },
  topology: { src: "topology", w: 1692, h: 983, alt: "Network topology: internal hosts and external addresses, with the alerting links from 10.42.0.10 to 198.51.100.66 drawn in their severity." },
} as const;

function Shot({ shot, eager, sizes, className }: { shot: (typeof SHOTS)[keyof typeof SHOTS]; eager?: boolean; sizes: string; className?: string }) {
  return (
    <a href={`/screens/${shot.src}.jpg`} className="group block rounded-md focus-visible:outline-2 focus-visible:outline-offset-4 focus-visible:outline-[var(--dv-line-focus)]">
    {/* Plain <img>: the files are pre-sized JPEGs in public/screens, so no runtime optimiser is needed. */}
    {/* eslint-disable-next-line @next/next/no-img-element */}
    <img
      src={`/screens/${shot.src}.jpg`}
      srcSet={`/screens/${shot.src}-1080.jpg 1080w, /screens/${shot.src}.jpg ${shot.w}w`}
      sizes={sizes}
      width={shot.w}
      height={shot.h}
      alt={shot.alt}
      loading={eager ? "eager" : "lazy"}
      decoding="async"
      className={`block h-auto w-full rounded-md border border-line-strong transition-[border-color] group-hover:border-[oklch(0.76_0.15_162/0.5)] ${className ?? ""}`}
    />
    <span className="sr-only"> (opens the full-size screenshot)</span>
    </a>
  );
}

function ShotCaption({ mark, children }: { mark: string; children: ReactNode }) {
  return (
    <figcaption className="mt-3 flex flex-wrap items-center gap-2 text-[12.5px] text-ink-3">
      <Exhibit mark={mark} source="screenshot of the running app" />
      <OriginStamp origin="simulation" size="xs" />
      <span>{children}</span>
    </figcaption>
  );
}

function Interface() {
  return (
    <Section id="interface" className="py-20 sm:py-24">
      <SectionHead id="interface" title="The interface, as it runs">
        <p>
          Screenshots of DECTOVAR during a built-in Multi-stage simulation: a scan, a brute force, a login and an upload from
          one external address. Every screen says the data is simulated, because it is.
        </p>
      </SectionHead>
      <figure className="mt-12">
        <Shot shot={SHOTS.command} sizes="(min-width: 1280px) 1180px, 100vw" />
        <ShotCaption mark="EXHIBIT C">Command Centre, posture shown for one origin at a time.</ShotCaption>
      </figure>
      <div className="mt-12 grid gap-10 lg:grid-cols-2">
        <figure>
          <Shot shot={SHOTS.investigation} sizes="(min-width: 1024px) 580px, 100vw" />
          <ShotCaption mark="EXHIBIT D">Incident investigation: six alerts, grouped, with the reason.</ShotCaption>
        </figure>
        <figure>
          <Shot shot={SHOTS.topology} sizes="(min-width: 1024px) 580px, 100vw" />
          <ShotCaption mark="EXHIBIT E">Topology: the alerting links in their severity.</ShotCaption>
        </figure>
      </div>
    </Section>
  );
}

function SectionHead({ id, title, children }: { id: string; title: string; children?: ReactNode }) {
  return (
    <div className="max-w-[720px]">
      <h2 id={`${id}-title`} className="font-display text-[30px] leading-[1.15] font-semibold tracking-[-0.025em] text-ink sm:text-[38px]">
        {title}
      </h2>
      {children ? <div className="mt-4 text-[17px] leading-7 text-ink-2">{children}</div> : null}
    </div>
  );
}

function Header() {
  return (
    <header className="dv-sleeve sticky top-0 z-50 border-x-0 border-t-0 shadow-none">
      <div className="mx-auto flex h-16 max-w-[1240px] items-center gap-6 px-5 sm:px-8">
        <Link href="/" className="flex items-center rounded-sm" aria-label="DECTOVAR home">
          <Wordmark />
        </Link>
        <nav aria-label="Sections" className="ml-2 hidden items-center gap-0.5 lg:flex xl:ml-6 xl:gap-1">
          {NAV.map((n) => (
            <a key={n.href} href={n.href} className="rounded-sm px-3 py-2 text-[13.5px] text-ink-2 transition-colors hover:text-ink">
              {n.label}
            </a>
          ))}
        </nav>
        <div className="ml-auto flex items-center gap-2">
          <ButtonLink href="/login" variant="ghost" size="sm">
            Sign in
          </ButtonLink>
          <ButtonLink href="/login" variant="primary" size="sm" className="max-sm:hidden">
            Open the interactive demo
          </ButtonLink>
        </div>
      </div>
    </header>
  );
}

function Hero() {
  return (
    <section aria-labelledby="hero-title" className="relative overflow-hidden">
      <div className="dv-grid dv-grid-fade pointer-events-none absolute inset-0" aria-hidden />
      <div className="relative mx-auto grid max-w-[1240px] items-center gap-12 px-5 pt-14 pb-20 sm:px-8 lg:grid-cols-12 lg:gap-10 lg:pt-20 lg:pb-20">
        <div className="lg:col-span-5">
          <h1 id="hero-title" className="font-display text-[40px] leading-[1.04] font-bold tracking-[-0.035em] text-ink sm:text-[54px] lg:text-[60px]">
            Turning Network Activity Into Actionable Cyber Intelligence.
          </h1>
          <p className="mt-6 max-w-[46ch] text-[17px] leading-7 text-ink-2">
            DECTOVAR reads flow and authentication telemetry, raises alerts that carry their own evidence, groups them
            into incidents, and records the response your team approves. DECTOVAR recommends; people act.
          </p>
          <div className="mt-9 flex flex-wrap items-center gap-3">
            <ButtonLink href="/login" variant="primary" size="lg" icon={<FlaskConical className="size-4" aria-hidden />}>
              Open the interactive demo
            </ButtonLink>
            <ButtonLink href="/login" variant="secondary" size="lg">
              Sign in
            </ButtonLink>
          </div>
          <p className="mt-4 text-[13px] leading-5 text-ink-3">The demo runs on simulated traffic, and every simulated event says so.</p>
        </div>
        <div className="lg:col-span-7">
          <HeroIllustration />
        </div>
      </div>
    </section>
  );
}

const STEPS = [
  {
    title: "Feed it traffic",
    body: "Point a sensor at a network interface, a pcap file or a Zeek conn.log. Or start one of the built-in scenarios.",
  },
  {
    title: "Watch detections arrive",
    body: "Rules and indicator matching inspect every event, and so does the anomaly model once it has been trained. Alerts reach the Live Threat Monitor as they are raised.",
  },
  {
    title: "Investigate the incident",
    body: "LEVI groups related alerts and says why. The investigation view lays out the timeline, the evidence and the hosts involved.",
  },
  {
    title: "Decide the response",
    body: "An analyst proposes an action, an admin approves it, a person carries it out, and DECTOVAR records who did what.",
  },
  {
    title: "Report",
    body: "Export a PDF, CSV or JSON report. Each one states whether its data was live, replayed or simulated.",
  },
];

function HowItWorks() {
  return (
    <Section id="how" className="py-20 sm:py-24">
      <SectionHead id="how" title="From first packet to a recorded response">
        <p>The same five steps whether the traffic comes from a sensor or from a simulation.</p>
      </SectionHead>
      <ol className="relative mt-14 grid gap-0 lg:grid-cols-5 lg:gap-6">
        <span className="absolute top-[11px] right-0 left-0 hidden h-px bg-line-strong lg:block" aria-hidden />
        <span className="absolute top-0 bottom-0 left-[11px] w-px bg-line-strong lg:hidden" aria-hidden />
        {STEPS.map((s, i) => (
          <li key={s.title} className="relative pb-10 pl-10 lg:pb-0 lg:pl-0">
            <span className="absolute top-0 left-0 flex size-[23px] items-center justify-center rounded-full border border-[oklch(0.76_0.15_162/0.55)] bg-ground font-mono text-[11px] text-emerald lg:relative">
              {i + 1}
            </span>
            <h3 className="font-display text-[17px] font-semibold tracking-[-0.01em] text-ink lg:mt-6">{s.title}</h3>
            <p className="mt-2 text-[14px] leading-6 text-ink-2">{s.body}</p>
          </li>
        ))}
      </ol>
    </Section>
  );
}

function Evidence() {
  return (
    <Section id="evidence" className="border-y border-line bg-sunken/60 py-20 sm:py-24">
      <div className="grid items-start gap-12 lg:grid-cols-12">
        <div className="lg:col-span-5">
          <SectionHead id="evidence" title="Every alert brings its evidence">
            <p>
              An alert stores what was observed, the threshold that applied at that moment, the named factors behind its
              risk score, and up to fifty sample events. An analyst can check the reasoning instead of trusting a colour.
            </p>
            <p className="mt-4">
              Detection runs on event time, so a replay at twenty times speed raises the same alerts as one at normal
              speed.
            </p>
          </SectionHead>
        </div>
        <figure className="lg:col-span-7">
          <Shot shot={SHOTS.evidence} sizes="(min-width: 1024px) 680px, 100vw" />
          <ShotCaption mark="EXHIBIT B">A real alert from the simulation run: observed against threshold, and the reasons behind its risk score.</ShotCaption>
        </figure>
      </div>
    </Section>
  );
}

function Origins() {
  return (
    <Section id="origin" className="py-20 sm:py-24">
      <div className="grid items-start gap-12 lg:grid-cols-12">
        <div className="lg:col-span-5 lg:order-2">
          <SectionHead id="origin" title="A simulation can never pass for live traffic">
            <p>
              Simulated and replayed events go through exactly the same pipeline as sensor events, and keep their origin
              all the way to the report. Anything that is not live carries a stamp that survives a screenshot.
            </p>
          </SectionHead>
        </div>
        <figure className="lg:col-span-7 lg:order-1">
          <div className="space-y-4 rounded-lg border border-line bg-panel p-5 shadow-panel sm:p-6">
            <OriginBand counts={{ live: 0, simulation: 1840, replay: 0 }} />
            <div className="flex flex-wrap items-center gap-3">
              <OriginStamp origin="live" showLive />
              <OriginStamp origin="replay" />
              <OriginStamp origin="simulation" />
            </div>
            <div className="border-t border-line pt-4">
              <p className="mb-3 text-[12.5px] font-medium text-ink-3">Severity reads without colour: label and pip count</p>
              <div className="flex flex-wrap gap-2">
                {SEVERITIES.map((s) => (
                  <SeverityBadge key={s} severity={s} />
                ))}
              </div>
            </div>
            <div className="flex flex-wrap gap-x-6 gap-y-2 border-t border-line pt-4">
              <StatusDot state="operational" label="Live feed" />
              <StatusDot state="degraded" label="Reconnecting" />
              <StatusDot state="offline" label="Offline" />
            </div>
          </div>
          <figcaption className="mt-3 flex flex-wrap items-center gap-2 text-[12.5px] text-ink-3">
            <Exhibit mark="EXHIBIT F" source="live render of DECTOVAR components" />
            <span>The count in the band is a sample.</span>
          </figcaption>
        </figure>
      </div>
    </Section>
  );
}

function ArchBox({ title, children, className }: { title: string; children: ReactNode; className?: string }) {
  return (
    <div className={`rounded-md border border-line-strong bg-panel p-4 ${className ?? ""}`}>
      <p className="font-display text-[14px] font-semibold text-ink">{title}</p>
      <div className="mt-2 text-[13px] leading-5 text-ink-2">{children}</div>
    </div>
  );
}

/** A real connector: on wide screens a line that spans the gap between boxes, ending in an arrowhead,
 * with its label stacked above; on narrow screens a vertical line with the label beside it. */
function Arrow({ lines }: { lines: string[] }) {
  return (
    <div className="flex items-stretch justify-center py-1 lg:min-w-[132px] lg:flex-col lg:px-0 lg:py-0" aria-hidden>
      <div className="flex items-center gap-3 lg:flex-col lg:items-stretch lg:justify-center lg:gap-2">
        <span className="relative ml-6 block h-12 w-px bg-[oklch(0.82_0.12_212/0.55)] lg:ml-0 lg:h-px lg:w-full">
          <span className="absolute -bottom-px left-1/2 size-0 -translate-x-1/2 border-x-[4px] border-t-[6px] border-x-transparent border-t-[oklch(0.82_0.12_212/0.8)] lg:top-1/2 lg:right-[-1px] lg:bottom-auto lg:left-auto lg:translate-x-0 lg:-translate-y-1/2 lg:border-y-[4px] lg:border-t-[4px] lg:border-r-0 lg:border-l-[6px] lg:border-y-transparent lg:border-t-transparent lg:border-l-[oklch(0.82_0.12_212/0.8)]" />
        </span>
        <span className="flex flex-col text-[12px] leading-4 text-ink-3 lg:order-first lg:px-3 lg:text-center">
          {lines.map((l) => (
            <span key={l}>{l}</span>
          ))}
        </span>
      </div>
    </div>
  );
}

function Architecture() {
  const modules = ["GHOST", "ARES", "PHANTOM", "CIPHER", "LEVI", "TITAN", "ORACLE"];
  return (
    <Section id="architecture" className="border-y border-line bg-sunken/60 py-20 sm:py-24">
      <SectionHead id="architecture" title="Small enough to read, built to be checked">
        <p>
          One FastAPI process holds the seven modules, PostgreSQL stores everything, and the browser reaches the API only
          through the web server, so credentials stay in httpOnly cookies.
        </p>
      </SectionHead>

      <div className="mt-14 grid items-center gap-0 lg:grid-cols-[1fr_auto_1.6fr_auto_1fr]">
        <div className="flex flex-col gap-3">
          <ArchBox title="Sensor">Live interface, pcap file or Zeek conn.log. A separate process, so the API never runs as root.</ArchBox>
          <ArchBox title="Run engine">Simulation scenarios and dataset replays, entering through the same ingest path.</ArchBox>
        </div>
        <Arrow lines={["HTTP API", "sensor key"]} />
        <div className="rounded-lg border border-[oklch(0.76_0.15_162/0.35)] bg-panel p-5">
          <div className="flex items-center justify-between gap-3">
            <p className="font-display text-[14px] font-semibold text-ink">API · one process</p>
            <span className="text-[12px] text-ink-3">FastAPI</span>
          </div>
          <ul className="mt-4 flex flex-wrap gap-1.5">
            {modules.map((m) => (
              <li key={m} className="rounded-sm border border-line-strong bg-raised px-2 py-1 font-display text-[11.5px] font-bold tracking-[0.06em] text-ink">
                {m}
              </li>
            ))}
          </ul>
          <p className="mt-4 text-[13px] leading-5 text-ink-2">
            Ingest, detection, correlation, incidents, intelligence, analytics and the WebSocket hub.
          </p>
          <div className="mt-4 rounded-md border border-line bg-sunken px-3 py-2.5 text-[13px] text-ink-2">
            <span className="font-medium text-ink">PostgreSQL 16</span> · events, alerts, incidents, actions, audit log
          </div>
        </div>
        <Arrow lines={["REST via same-origin proxy", "WebSocket, single-use ticket"]} />
        <ArchBox title="Browser">
          The web app you are looking at. REST is the source of truth; the socket only says when to look again.
        </ArchBox>
      </div>

      <dl className="mt-14 grid gap-x-12 gap-y-6 text-[14px] leading-6 md:grid-cols-3">
        <div className="border-t border-line pt-4">
          <dt className="font-medium text-ink">Deterministic engine</dt>
          <dd className="mt-1 text-ink-2">The rule engine is plain code with no I/O. The same events in the same order always give the same alerts.</dd>
        </div>
        <div className="border-t border-line pt-4">
          <dt className="font-medium text-ink">One worker, on purpose</dt>
          <dd className="mt-1 text-ink-2">Rule windows and the socket hub live in memory. Scaling out needs a broker, and the docs say so.</dd>
        </div>
        <div className="border-t border-line pt-4">
          <dt className="font-medium text-ink">Evaluated, not asserted</dt>
          <dd className="mt-1 text-ink-2">Detection figures are read from files that evaluation scripts write, measured on synthetic traffic and shown with their limitations. None are typed in by hand.</dd>
        </div>
      </dl>
    </Section>
  );
}

const REFUSALS: [string, string][] = [
  ["Call an address clean because a source was unreachable.", "Intelligence that is stale or unavailable is shown as exactly that. “No match” is never “safe”."],
  ["Act on your network.", "Response actions are approved and recorded in DECTOVAR, then carried out by a person. There is no execution code."],
  ["Let a simulation pass for live traffic.", "Every non-live row, chart and report section carries its origin."],
  ["Send internal addresses to third parties.", "Lookups go out only for external addresses, and only when a provider key is configured."],
  ["Send packets during a simulation.", "Scenarios write events into the pipeline. External addresses come from documentation ranges."],
  ["Dress a template up as a language model.", "Incident summaries are templates over stored evidence, labelled as such. The anomaly model needs training before it scores anything, and the analysis page says so."],
];

const CONTROLS = [
  "httpOnly, SameSite=Strict session cookies",
  "CSRF header required on every write",
  "Login throttling per account and per address",
  "Sessions end at once on logout, password or role change",
  "A disruptive action needs a second person to approve it",
  "Audit log of administrative changes",
  "Content-Security-Policy with a per-request nonce",
];

function Trust() {
  return (
    <Section id="trust" className="py-20 sm:py-24">
      <SectionHead id="trust" title="What DECTOVAR will not do">
        <p>A security tool earns trust by being plain about its limits. These are design rules the code enforces, not settings.</p>
      </SectionHead>
      <div className="mt-12 grid gap-12 lg:grid-cols-12">
        <table className="w-full border-collapse text-[14px] leading-6 lg:col-span-8">
          <caption className="sr-only">Things DECTOVAR refuses to do, and what it does instead</caption>
          <thead>
            <tr className="text-left text-[12.5px] text-ink-3">
              <th scope="col" className="w-[42%] pb-3 font-medium">It will not</th>
              <th scope="col" className="pb-3 font-medium">Instead</th>
            </tr>
          </thead>
          <tbody>
            {REFUSALS.map(([no, yes]) => (
              <tr key={no} className="border-t border-line align-top">
                <th scope="row" className="py-4 pr-6 text-left font-medium text-ink">
                  <span className="flex gap-2.5">
                    <Ban className="mt-1 size-4 shrink-0 text-ink-3" aria-hidden />
                    {no}
                  </span>
                </th>
                <td className="py-4 text-ink-2">{yes}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="lg:col-span-4">
          <h3 className="font-display text-[17px] font-semibold text-ink">How the product protects itself</h3>
          <ul className="mt-4 space-y-3 text-[14px] leading-6 text-ink-2">
            {CONTROLS.map((c) => (
              <li key={c} className="flex gap-2.5">
                <Check className="mt-1 size-4 shrink-0 text-emerald" aria-hidden />
                {c}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </Section>
  );
}

function DemoCta() {
  return (
    <section aria-labelledby="demo-title" className="relative overflow-hidden border-t border-line">
      <div className="dv-grid absolute inset-0 opacity-70" aria-hidden />
      <div className="dv-ruler-x absolute inset-x-0 top-0 h-2.5 opacity-60" aria-hidden />
      <div className="relative mx-auto flex max-w-[1240px] flex-col items-start gap-8 px-5 py-24 sm:px-8 lg:flex-row lg:items-end lg:justify-between">
        <div className="max-w-[640px]">
          <h2 id="demo-title" className="font-display text-[32px] leading-[1.12] font-semibold tracking-[-0.025em] text-ink sm:text-[42px]">
            See it work on simulated traffic
          </h2>
          <p className="mt-4 text-[16px] leading-7 text-ink-2">
            The demo analyst can run the built-in scenarios: a port scan, a horizontal sweep, an SSH brute force, a
            credential compromise, a data exfiltration and a multi-stage attack. Everything they produce is stamped as
            simulated.
          </p>
        </div>
        <ButtonLink href="/login" variant="primary" size="lg" icon={<ArrowRight className="size-4" aria-hidden />} className="flex-row-reverse">
          Open the interactive demo
        </ButtonLink>
      </div>
    </section>
  );
}

function Footer() {
  return (
    <footer className="border-t border-line bg-sunken">
      <div className="mx-auto flex max-w-[1240px] flex-col gap-8 px-5 py-10 sm:px-8 md:flex-row md:items-start md:justify-between">
        <div className="max-w-[360px]">
          <div className="flex items-center gap-2.5">
            <LogoMark className="size-6" />
            <span className="font-display text-[14px] font-bold tracking-[0.16em] text-ink">DECTOVAR</span>
          </div>
          <p className="mt-3 text-[13px] leading-5 text-ink-3">Turning network activity into actionable cyber intelligence.</p>
        </div>
        <nav aria-label="Footer" className="grid grid-cols-2 gap-x-12 gap-y-2 text-[13.5px]">
          {NAV.map((n) => (
            <a key={n.href} href={n.href} className="text-ink-2 hover:text-ink">
              {n.label}
            </a>
          ))}
          <Link href="/login" className="text-ink-2 hover:text-ink">
            Sign in
          </Link>
          <Link href="/login" className="text-ink-2 hover:text-ink">
            Interactive demo
          </Link>
        </nav>
      </div>
      <div className="mx-auto max-w-[1240px] border-t border-line px-5 py-5 text-[12px] text-ink-3 sm:px-8">
        DECTOVAR records and recommends. It never acts on a network.
      </div>
    </footer>
  );
}

export function Landing() {
  return (
    <>
      <Header />
      <main id="main">
        <Hero />
        <Section id="modules" className="border-t border-line py-20 sm:py-24">
          <SectionHead id="modules" title="Seven modules. One pipeline.">
            <p>
              Events enter through GHOST and are inspected by three detectors side by side. What they find flows on to
              correlation, response and reporting. Hover or focus a module to find it on the line.
            </p>
          </SectionHead>
          <div className="mt-12">
            <Pipeline />
          </div>
        </Section>
        <Evidence />
        <Interface />
        <HowItWorks />
        <Architecture />
        <Origins />
        <Trust />
        <DemoCta />
      </main>
      <Footer />
    </>
  );
}
