"use client";

import { BarChart3, Table2 } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { ScrollRegion } from "@/components/ui/scroll-region";

/**
 * Every chart ships with a table view of the same rows, so nothing depends on reading
 * colour or hovering. The toggle sits with the panel's title.
 */
export function ChartFrame({
  title,
  description,
  meta,
  chart,
  table,
  className,
  actions,
  id,
}: {
  title: string;
  description?: ReactNode;
  meta?: ReactNode;
  chart: ReactNode;
  table: ReactNode;
  className?: string;
  actions?: ReactNode;
  id?: string;
}) {
  const [view, setView] = useState<"chart" | "table">("chart");
  return (
    <Panel className={className} aria-labelledby={id}>
      <PanelHeader
        id={id}
        title={title}
        description={description}
        meta={meta}
        actions={
          <>
            {actions}
            <Segmented
              label={`${title}: view`}
              value={view}
              onChange={setView}
              options={[
                { value: "chart", label: "Chart", title: "Show as chart" },
                { value: "table", label: "Table", title: "Show as table" },
              ]}
            />
          </>
        }
      />
      <div className="px-5 pb-5">{view === "chart" ? chart : <ScrollRegion label={`${title}: table, scrolls`} className="max-h-[360px] overflow-auto">{table}</ScrollRegion>}</div>
      <span className="sr-only">
        <BarChart3 aria-hidden />
        <Table2 aria-hidden />
      </span>
    </Panel>
  );
}

/** Plain data table for chart views. Values are text. */
export function DataTable({ columns, rows, caption }: { columns: { key: string; label: string; align?: "left" | "right" }[]; rows: Record<string, ReactNode>[]; caption: string }) {
  return (
    <table className="w-full border-collapse text-[13px]">
      <caption className="sr-only">{caption}</caption>
      <thead className="sticky top-0 bg-panel">
        <tr className="text-[12px] text-ink-3">
          {columns.map((c) => (
            <th key={c.key} scope="col" className={`py-2 pr-4 font-medium last:pr-0 ${c.align === "right" ? "text-right" : "text-left"}`}>
              {c.label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i} className="border-t border-line">
            {columns.map((c) => (
              <td key={c.key} className={`py-2 pr-4 tabular-nums last:pr-0 ${c.align === "right" ? "text-right font-mono" : "text-left"} text-ink-2`}>
                {r[c.key]}
              </td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}
