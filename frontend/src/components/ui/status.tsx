import { cn } from "@/lib/cn";

export type Health = "operational" | "degraded" | "idle" | "offline" | "connecting";

const DOT: Record<Health, string> = {
  operational: "bg-emerald",
  degraded: "bg-sev-medium",
  idle: "bg-ink-3",
  offline: "bg-sev-critical",
  connecting: "bg-cyan",
};

const LABEL: Record<Health, string> = {
  operational: "Operational",
  degraded: "Degraded",
  idle: "Idle",
  offline: "Offline",
  connecting: "Connecting",
};

/** A state dot that always travels with its word. Pulses only while connecting. */
export function StatusDot({ state, label, className }: { state: Health; label?: string; className?: string }) {
  return (
    <span className={cn("inline-flex items-center gap-2 text-[13px] text-ink-2", className)}>
      <span className="relative flex size-2" aria-hidden>
        {state === "connecting" || state === "operational" ? (
          <span
            className={cn(
              "absolute inline-flex size-full rounded-full opacity-60",
              DOT[state],
              state === "connecting" ? "animate-ping" : "animate-[dv-breathe_3s_ease-in-out_infinite]",
            )}
          />
        ) : null}
        <span className={cn("relative inline-flex size-2 rounded-full", DOT[state])} />
      </span>
      {label ?? LABEL[state]}
    </span>
  );
}
