"use client";

import { motion } from "motion/react";
import { useState } from "react";
import { cn } from "@/lib/cn";
import { MODULE_INFO, type Module } from "@/lib/domain";
import { usePrefersReducedMotion } from "@/lib/use-reduced-motion";
import { ScrollRegion } from "@/components/ui/scroll-region";

/**
 * The seven modules as one line: GHOST ingests, three detectors run side by side, LEVI
 * merges and correlates, TITAN carries the response, ORACLE reports. The ledger beneath
 * is the detail; focusing or hovering a row lights its station.
 */

const ST: Record<Module, { x: number; y: number; label: "below" | "above" }> = {
  ghost: { x: 120, y: 120, label: "below" },
  ares: { x: 400, y: 52, label: "above" },
  phantom: { x: 400, y: 120, label: "above" },
  cipher: { x: 400, y: 192, label: "above" },
  levi: { x: 640, y: 120, label: "below" },
  titan: { x: 800, y: 120, label: "below" },
  oracle: { x: 940, y: 120, label: "below" },
};

const TRACKS = [
  "M20,120 H120",
  "M120,120 C230,120 270,52 400,52",
  "M120,120 H400",
  "M120,120 C230,120 270,192 400,192",
  "M400,52 C520,52 540,120 640,120",
  "M400,120 H640",
  "M400,192 C520,192 540,120 640,120",
  "M640,120 H940",
];

export function Pipeline() {
  const reduce = usePrefersReducedMotion();
  const [active, setActive] = useState<Module | null>(null);

  return (
    <div>
      <ScrollRegion label="Pipeline diagram, scrolls sideways" className="-mx-4 overflow-x-auto px-4 sm:mx-0 sm:px-0">
        <svg viewBox="0 0 1000 250" className="block h-auto w-full min-w-[640px]" role="img" aria-label="Pipeline: sensors and the run engine feed GHOST; ARES, PHANTOM and CIPHER inspect every event in parallel; LEVI deduplicates, scores and correlates; TITAN runs incidents and response; ORACLE reports.">
          <defs>
            <path id="dv-main-track" d="M20,120 H940" />
          </defs>
          <text x="20" y="104" className="fill-ink-3 font-sans text-[12px]">
            Sensors · run engine
          </text>
          {/* Static track: always present, so print, full-page capture and no-script still show the line. */}
          {TRACKS.map((d) => (
            <path key={`base-${d}`} d={d} fill="none" stroke="oklch(0.76 0.15 162 / 0.22)" strokeWidth="2" strokeLinecap="round" />
          ))}
          {/* Drawn-in overlay. Under reduced motion it is not rendered at all. */}
          {!reduce
            ? TRACKS.map((d, i) => (
                <motion.path
                  key={d}
                  d={d}
                  fill="none"
                  stroke="oklch(0.76 0.15 162 / 0.6)"
                  strokeWidth="2"
                  strokeLinecap="round"
                  initial={{ pathLength: 0 }}
                  whileInView={{ pathLength: 1 }}
                  viewport={{ once: true, margin: "-80px" }}
                  transition={{ duration: 0.9, delay: 0.08 * i, ease: [0.16, 1, 0.3, 1] }}
                />
              ))
            : TRACKS.map((d) => (
                <path key={`still-${d}`} d={d} fill="none" stroke="oklch(0.76 0.15 162 / 0.6)" strokeWidth="2" strokeLinecap="round" />
              ))}
          {!reduce ? (
            <circle r="3.5" fill="var(--dv-cyan)">
              <animateMotion dur="5.5s" repeatCount="indefinite">
                <mpath href="#dv-main-track" />
              </animateMotion>
            </circle>
          ) : null}
          {MODULE_INFO.map((m) => {
            const s = ST[m.id];
            const on = active === m.id;
            const tx = s.x;
            const ty = s.label === "above" ? s.y - 20 : s.y + 34;
            return (
              <g key={m.id}>
                <circle
                  cx={s.x}
                  cy={s.y}
                  r={on ? 12 : 9.5}
                  fill="var(--dv-ground)"
                  stroke={on ? "var(--dv-cyan)" : "var(--dv-emerald)"}
                  strokeWidth="2.5"
                  style={{ transition: "r 200ms, stroke 200ms" }}
                />
                <circle cx={s.x} cy={s.y} r="3" fill={on ? "var(--dv-cyan)" : "var(--dv-emerald)"} />
                <text
                  x={tx}
                  y={ty}
                  textAnchor="middle"
                  className={cn("font-display text-[15px] font-bold tracking-[0.06em]", on ? "fill-cyan" : "fill-ink")}
                >
                  {m.name}
                </text>
                {s.label === "below" ? (
                  <text x={tx} y={ty + 18} textAnchor="middle" className="fill-ink-3 font-sans text-[12px]">
                    {m.role}
                  </text>
                ) : null}
              </g>
            );
          })}
        </svg>
      </ScrollRegion>

      <dl className="mt-10 grid gap-x-12 md:grid-cols-2">
        {MODULE_INFO.map((m) => (
          <div
            key={m.id}
            tabIndex={0}
            onMouseEnter={() => setActive(m.id)}
            onMouseLeave={() => setActive(null)}
            onFocus={() => setActive(m.id)}
            onBlur={() => setActive(null)}
            className={cn(
              "grid grid-cols-[112px_1fr] gap-x-5 border-t border-line py-5 transition-colors duration-200",
              "focus-visible:bg-[oklch(1_0_0/0.025)]",
              active === m.id && "border-[oklch(0.82_0.12_212/0.4)]",
            )}
          >
            <dt>
              <span className={cn("block font-display text-[15px] font-bold tracking-[0.06em]", active === m.id ? "text-cyan" : "text-ink")}>{m.name}</span>
              <span className="mt-0.5 block text-[12.5px] text-ink-3">{m.role}</span>
            </dt>
            <dd className="text-[14px] leading-6 text-ink-2">{m.summary}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
