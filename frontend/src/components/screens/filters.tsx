"use client";

import { Segmented } from "@/components/ui/segmented";
import { WINDOWS, WINDOW_LABEL, type Origin, type TimeWindow } from "@/lib/domain";
import { useQueryState } from "@/lib/use-query-state";

export type OriginFilter = "all" | Origin;
const ORIGIN_FILTERS = ["all", "live", "replay", "simulation"] as const;

export function useWindowFilter(fallback: TimeWindow = "1h") {
  return useQueryState<TimeWindow>("window", fallback, WINDOWS);
}

export function useOriginFilter() {
  return useQueryState<OriginFilter>("origin", "all", ORIGIN_FILTERS);
}

export function WindowControl({ value, onChange }: { value: TimeWindow; onChange: (v: TimeWindow) => void }) {
  return (
    <Segmented
      label="Time window"
      value={value}
      onChange={onChange}
      options={WINDOWS.map((w) => ({ value: w, label: w, title: `Last ${WINDOW_LABEL[w]}` }))}
    />
  );
}

export function OriginControl({ value, onChange }: { value: OriginFilter; onChange: (v: OriginFilter) => void }) {
  return (
    <Segmented
      label="Origin"
      value={value}
      onChange={onChange}
      options={[
        { value: "all", label: "All origins" },
        { value: "live", label: "Live" },
        { value: "replay", label: "Replay" },
        { value: "simulation", label: "Simulation" },
      ]}
    />
  );
}

export function originParam(v: OriginFilter): Origin | null {
  return v === "all" ? null : v;
}
