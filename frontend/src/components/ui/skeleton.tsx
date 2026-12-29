import { cn } from "@/lib/cn";

export function Skeleton({ className }: { className?: string }) {
  return (
    <span
      aria-hidden
      className={cn(
        "block animate-[dv-shimmer_1.6s_ease-in-out_infinite] rounded-sm bg-[linear-gradient(90deg,oklch(1_0_0/0.045),oklch(1_0_0/0.09),oklch(1_0_0/0.045))] bg-[length:200%_100%]",
        className,
      )}
    />
  );
}

export function SkeletonRows({ rows = 5, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn("space-y-2.5", className)} role="status" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-9" />
      ))}
    </div>
  );
}
