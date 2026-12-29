"use client";

import { AnimatePresence, motion } from "motion/react";
import { useEffect, useState } from "react";
import { SeverityBadge } from "@/components/ui/severity";
import { cn } from "@/lib/cn";
import { usePrefersReducedMotion } from "@/lib/use-reduced-motion";

/**
 * Hero illustration: ordinary traffic, then one external address probes an internal host,
 * the path is flagged, and an exhibit tag unfolds with what was observed. It is a drawing,
 * not data, and is captioned as such. External addresses come from documentation ranges.
 */

type Phase = "calm" | "probe" | "flagged";

interface Node {
  id: string;
  x: number;
  y: number;
  label: string;
  kind: "internal" | "external" | "gateway";
}

const NODES: Node[] = [
  { id: "gw", x: 262, y: 246, label: "10.0.0.1", kind: "gateway" },
  { id: "web", x: 150, y: 128, label: "10.0.2.10", kind: "internal" },
  { id: "db", x: 104, y: 262, label: "10.0.2.21", kind: "internal" },
  { id: "ws1", x: 168, y: 378, label: "10.0.8.31", kind: "internal" },
  { id: "ws2", x: 248, y: 408, label: "10.0.8.44", kind: "internal" },
  { id: "target", x: 352, y: 118, label: "10.0.4.12", kind: "internal" },
  { id: "ext-a", x: 572, y: 86, label: "203.0.113.7", kind: "external" },
  { id: "ext-b", x: 618, y: 172, label: "198.51.100.23", kind: "external" },
  { id: "ext-c", x: 640, y: 244, label: "192.0.2.40", kind: "external" },
];

const byId = Object.fromEntries(NODES.map((n) => [n.id, n])) as Record<string, Node>;

function curve(a: Node, b: Node, bend = 0.12): string {
  const mx = (a.x + b.x) / 2;
  const my = (a.y + b.y) / 2;
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const cx = mx - dy * bend;
  const cy = my + dx * bend;
  return `M${a.x},${a.y} Q${cx.toFixed(1)},${cy.toFixed(1)} ${b.x},${b.y}`;
}

interface Edge {
  id: string;
  from: string;
  to: string;
  bend?: number;
  packets: number;
  dur: number;
}

const EDGES: Edge[] = [
  { id: "e-web", from: "web", to: "gw", packets: 2, dur: 3.2 },
  { id: "e-db", from: "db", to: "gw", bend: -0.1, packets: 2, dur: 3.8 },
  { id: "e-ws1", from: "ws1", to: "gw", packets: 1, dur: 3.4 },
  { id: "e-ws2", from: "ws2", to: "gw", bend: -0.1, packets: 2, dur: 3.0 },
  { id: "e-web-db", from: "web", to: "db", bend: 0.18, packets: 1, dur: 4.2 },
  { id: "e-tgt", from: "target", to: "gw", bend: 0.1, packets: 1, dur: 3.6 },
  { id: "e-b", from: "gw", to: "ext-b", bend: 0.06, packets: 2, dur: 3.9 },
  { id: "e-c", from: "gw", to: "ext-c", bend: -0.12, packets: 1, dur: 4.4 },
];

const PROBE: Edge = { id: "e-probe", from: "ext-a", to: "target", bend: -0.14, packets: 7, dur: 1.15 };

export function HeroIllustration() {
  const reduce = usePrefersReducedMotion();
  const [phase, setPhase] = useState<Phase>("calm");
  const shown: Phase = reduce ? "flagged" : phase;

  useEffect(() => {
    if (reduce) return;
    // calm 2.6 s → probing 2.4 s → flagged 6 s → loop
    const timers: ReturnType<typeof setTimeout>[] = [];
    const loop = () => {
      setPhase("calm");
      timers.push(setTimeout(() => setPhase("probe"), 2600));
      timers.push(setTimeout(() => setPhase("flagged"), 5000));
      timers.push(setTimeout(loop, 11000));
    };
    loop();
    return () => timers.forEach(clearTimeout);
  }, [reduce]);

  const hot = shown !== "calm";
  const flagged = shown === "flagged";
  const probePath = curve(byId[PROBE.from], byId[PROBE.to], PROBE.bend);

  return (
    <figure className="relative">
      <div className="relative overflow-hidden rounded-lg border border-line bg-sunken/80">
        <div className="dv-grid absolute inset-0 opacity-80" aria-hidden />
        <div className="dv-ruler-x absolute inset-x-0 top-0 h-2.5 opacity-60" aria-hidden />
        <div className="dv-ruler-y absolute inset-y-0 left-0 w-2.5 opacity-60" aria-hidden />

        <svg
          viewBox="0 0 680 480"
          className="relative block h-auto w-full"
          role="img"
          aria-label="Illustration: internal hosts exchange ordinary traffic; an external address probes many ports on host 10.0.4.12, and the path is flagged as a high-severity port scan with its evidence attached."
        >
          <defs>
            <radialGradient id="dv-hero-halo" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="var(--dv-sev-high)" stopOpacity="0.28" />
              <stop offset="100%" stopColor="var(--dv-sev-high)" stopOpacity="0" />
            </radialGradient>
            {EDGES.map((e) => (
              <path key={e.id} id={`p-${e.id}`} d={curve(byId[e.from], byId[e.to], e.bend)} />
            ))}
            <path id="p-probe" d={probePath} />
          </defs>

          {/* Internal address space */}
          <rect x="54" y="66" width="370" height="380" rx="18" fill="oklch(1 0 0 / 0.018)" stroke="oklch(1 0 0 / 0.1)" strokeDasharray="3 5" />
          <text x="72" y="92" className="fill-ink-3 font-sans text-[11px]">
            Internal · 10.0.0.0/16
          </text>
          <text x="500" y="40" className="fill-ink-3 font-sans text-[11px]">
            External · documentation ranges
          </text>

          {/* Edges */}
          {EDGES.map((e) => (
            <use key={e.id} href={`#p-${e.id}`} fill="none" stroke="oklch(0.82 0.12 212 / 0.22)" strokeWidth="1.2" />
          ))}
          <motion.path
            d={probePath}
            fill="none"
            strokeLinecap="round"
            initial={false}
            animate={{
              stroke: flagged ? "var(--dv-sev-high)" : hot ? "oklch(0.82 0.12 212 / 0.7)" : "oklch(1 0 0 / 0.08)",
              strokeWidth: flagged ? 2.2 : hot ? 1.6 : 1,
            }}
            transition={{ duration: 0.6, ease: [0.16, 1, 0.3, 1] }}
            strokeDasharray={flagged ? "0" : "4 6"}
          />

          {/* Packets on ordinary edges */}
          {!reduce &&
            EDGES.flatMap((e) =>
              Array.from({ length: e.packets }, (_, i) => (
                <circle key={`${e.id}-${i}`} r="2.2" fill="var(--dv-cyan)" opacity="0.85">
                  <animateMotion dur={`${e.dur}s`} begin={`${(i * e.dur) / e.packets}s`} repeatCount="indefinite" keyPoints={i % 2 ? "1;0" : "0;1"} keyTimes="0;1" calcMode="linear">
                    <mpath href={`#p-${e.id}`} />
                  </animateMotion>
                </circle>
              )),
            )}

          {/* Probe burst */}
          {!reduce && hot
            ? Array.from({ length: PROBE.packets }, (_, i) => (
                <circle key={`probe-${i}`} r="2.4" fill={flagged ? "var(--dv-sev-high)" : "var(--dv-cyan)"}>
                  <animateMotion dur={`${PROBE.dur}s`} begin={`${(i * PROBE.dur) / PROBE.packets}s`} repeatCount="indefinite">
                    <mpath href="#p-probe" />
                  </animateMotion>
                </circle>
              ))
            : null}

          {/* Flag halo on the target */}
          <AnimatePresence>
            {flagged ? (
              <motion.circle
                cx={byId.target.x}
                cy={byId.target.y}
                r="46"
                fill="url(#dv-hero-halo)"
                initial={{ opacity: 0, scale: 0.6 }}
                animate={{ opacity: 1, scale: 1 }}
                exit={{ opacity: 0 }}
                transition={{ duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
                style={{ transformOrigin: `${byId.target.x}px ${byId.target.y}px` }}
              />
            ) : null}
          </AnimatePresence>

          {/* Nodes */}
          {NODES.map((n) => {
            const isTarget = n.id === "target";
            const isAttacker = n.id === "ext-a";
            const stroke =
              (isTarget || isAttacker) && flagged
                ? "var(--dv-sev-high)"
                : n.kind === "external"
                  ? "oklch(0.82 0.12 212 / 0.75)"
                  : "oklch(0.76 0.15 162 / 0.85)";
            const labelRight = n.x < 500 && !isTarget;
            return (
              <g key={n.id}>
                {n.kind === "gateway" ? (
                  <rect x={n.x - 11} y={n.y - 11} width="22" height="22" rx="5" fill="var(--dv-panel)" stroke={stroke} strokeWidth="1.5" />
                ) : n.kind === "external" ? (
                  <path
                    d={`M${n.x} ${n.y - 10} L${n.x + 10} ${n.y} L${n.x} ${n.y + 10} L${n.x - 10} ${n.y} Z`}
                    fill="var(--dv-panel)"
                    stroke={stroke}
                    strokeWidth="1.5"
                    style={{ transition: "stroke 400ms" }}
                  />
                ) : (
                  <circle cx={n.x} cy={n.y} r="9" fill="var(--dv-panel)" stroke={stroke} strokeWidth="1.5" style={{ transition: "stroke 400ms" }} />
                )}
                <circle cx={n.x} cy={n.y} r="2.4" fill={stroke} />
                <text
                  x={labelRight ? n.x + 16 : n.x - 16}
                  y={n.y + 4}
                  textAnchor={labelRight ? "start" : "end"}
                  className={isTarget && flagged ? "fill-ink font-mono text-[11.5px]" : "fill-ink-2 font-mono text-[11px]"}
                >
                  {n.label}
                </text>
              </g>
            );
          })}
        </svg>

        {/* The exhibit tag: over the drawing from sm up, beneath it on phones. Always mounted so nothing shifts. */}
        <motion.div
          initial={false}
          animate={
            flagged
              ? { opacity: 1, y: 0, clipPath: "inset(0% 0% 0% 0%)" }
              : { opacity: 0, y: 10, clipPath: "inset(0% 0% 100% 0%)" }
          }
          transition={{ duration: reduce ? 0 : 0.55, ease: [0.16, 1, 0.3, 1] }}
          className={cn(
            "dv-sleeve relative mx-3 mb-3 rounded-md p-3.5 sm:absolute sm:right-[4%] sm:bottom-[5%] sm:m-0 sm:w-[min(300px,52%)] sm:p-4",
          )}
          aria-hidden
        >
          <div className="flex items-center justify-between gap-2">
            <span className="font-display text-[11.5px] font-bold tracking-[0.04em] text-emerald">EXHIBIT A</span>
            <SeverityBadge severity="high" />
          </div>
          <p className="mt-2 text-[13.5px] font-semibold text-ink">Vertical port scan</p>
          <p className="font-mono text-[11.5px] text-ink-3">203.0.113.7 → 10.0.4.12</p>
          <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-[12px]">
            <dt className="text-ink-3">Observed</dt>
            <dd className="text-ink">distinct ports in the window</dd>
            <dt className="text-ink-3">Against</dt>
            <dd className="text-ink">the rule&apos;s threshold</dd>
            <dt className="text-ink-3">Attached</dt>
            <dd className="text-ink">sample flow ids</dd>
          </dl>
        </motion.div>
      </div>
      <figcaption className="mt-3 flex items-center gap-2 text-[12.5px] text-ink-3">
        <span className="inline-block h-px w-5 bg-ink-4" aria-hidden />
        Illustration. Not live data. Addresses are from documentation ranges.
      </figcaption>
    </figure>
  );
}
