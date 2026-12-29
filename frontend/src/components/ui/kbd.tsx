import { cn } from "@/lib/cn";

export function Kbd({ children, className }: { children: string; className?: string }) {
  return (
    <kbd
      className={cn(
        "inline-flex h-5 min-w-5 items-center justify-center rounded-[4px] border border-line-strong bg-sunken px-1 font-mono text-[11px] text-ink-3",
        className,
      )}
    >
      {children}
    </kbd>
  );
}
