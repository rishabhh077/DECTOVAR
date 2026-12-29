import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

/**
 * Exhibit tag: the product's signature label. A hairline tag with a clipped corner that
 * names where a piece of evidence or a figure came from: its source and, when known,
 * its origin. Used on previews, evidence blocks and report sections.
 */
export function Exhibit({
  mark,
  source,
  children,
  className,
}: {
  mark: string;
  source?: ReactNode;
  children?: ReactNode;
  className?: string;
}) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-2 border border-line-strong bg-sunken py-1 pr-2.5 pl-2 text-[11.5px] leading-4 text-ink-2",
        "[clip-path:polygon(0_0,calc(100%-7px)_0,100%_7px,100%_100%,0_100%)]",
        className,
      )}
    >
      <span className="font-display font-bold tracking-[0.02em] text-emerald">{mark}</span>
      {source ? <span className="truncate text-ink-3">{source}</span> : null}
      {children}
    </span>
  );
}
