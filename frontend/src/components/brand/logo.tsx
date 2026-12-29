import { cn } from "@/lib/cn";

/**
 * The DECTOVAR mark: a "D" drawn as a traced path. The outline is the network,
 * the cyan node on its apex is the flagged point, the inner trace is the evidence line
 * running back to it.
 */
export function LogoMark({ className, title }: { className?: string; title?: string }) {
  return (
    <svg
      viewBox="0 0 24 24"
      className={cn("size-6", className)}
      role={title ? "img" : undefined}
      aria-label={title}
      aria-hidden={title ? undefined : true}
      fill="none"
    >
      <path
        d="M5.5 3.5h4.75c5.25 0 8.75 3.7 8.75 8.5s-3.5 8.5-8.75 8.5H5.5z"
        stroke="var(--dv-emerald)"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      <path d="M9.5 12h6.2" stroke="var(--dv-emerald)" strokeOpacity="0.55" strokeWidth="1.4" strokeLinecap="round" strokeDasharray="1.4 2.2" />
      <circle cx="9.5" cy="12" r="1.5" fill="var(--dv-emerald)" />
      <circle cx="19" cy="12" r="2.6" fill="var(--dv-ground)" stroke="var(--dv-cyan)" strokeWidth="1.6" />
      <circle cx="19" cy="12" r="0.9" fill="var(--dv-cyan)" />
    </svg>
  );
}

export function Wordmark({ className, compact = false }: { className?: string; compact?: boolean }) {
  return (
    <span className={cn("inline-flex items-center gap-2.5 leading-none", className)}>
      <LogoMark className="size-6.5" />
      {compact ? (
        <span className="sr-only">DECTOVAR</span>
      ) : (
        <span className="font-display text-[15px] leading-none font-bold tracking-[0.16em] text-ink">DECTOVAR</span>
      )}
    </span>
  );
}
