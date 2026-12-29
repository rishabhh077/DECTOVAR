"use client";

import { motion } from "motion/react";
import type { ReactNode } from "react";

/**
 * Ranked horizontal bars for one measure: a label, a thin bar from a shared baseline,
 * and the value as text. One hue, no legend; hover shows the exact value via title.
 */
export function BarList({
  items,
  format,
  color = "var(--dv-cyan)",
  empty,
}: {
  items: { key: string; label: ReactNode; value: number; hint?: string; detail?: ReactNode }[];
  format: (n: number) => string;
  color?: string;
  empty?: ReactNode;
}) {
  if (items.length === 0) return <>{empty}</>;
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <ul className="space-y-2.5">
      {items.map((i) => (
        <li key={i.key} className="grid grid-cols-[minmax(0,1fr)_auto] items-center gap-x-4 gap-y-1" title={i.hint}>
          <div className="flex min-w-0 items-center gap-2 text-[13px] text-ink-2">
            <span className="truncate">{i.label}</span>
            {i.detail}
          </div>
          <span className="font-mono text-[12.5px] text-ink tabular-nums">{format(i.value)}</span>
          <span className="col-span-2 h-1.5 overflow-hidden rounded-full bg-[oklch(1_0_0/0.05)]" aria-hidden>
            <motion.span
              className="block h-full rounded-r-[4px]"
              style={{ background: color }}
              initial={false}
              animate={{ width: `${Math.max(1.5, (i.value / max) * 100)}%` }}
              transition={{ duration: 0.5, ease: [0.16, 1, 0.3, 1] }}
            />
          </span>
        </li>
      ))}
    </ul>
  );
}
