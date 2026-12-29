import type { ReactNode } from "react";

/** Tooltip body shared by every chart: a title, then label/value rows in text inks. */
export function TooltipCard({ title, rows }: { title: ReactNode; rows: { label: ReactNode; value: ReactNode; swatch?: string }[] }) {
  return (
    <div className="dv-sleeve pointer-events-none min-w-[180px] rounded-md px-3 py-2.5 text-[12.5px]">
      <p className="mb-1.5 font-medium text-ink">{title}</p>
      <dl className="space-y-1">
        {rows.map((r, i) => (
          <div key={i} className="flex items-center gap-2">
            {r.swatch ? <span className="size-2 shrink-0 rounded-[2px]" style={{ background: r.swatch }} aria-hidden /> : null}
            <dt className="flex-1 text-ink-3">{r.label}</dt>
            <dd className="font-mono text-ink tabular-nums">{r.value}</dd>
          </div>
        ))}
      </dl>
    </div>
  );
}
