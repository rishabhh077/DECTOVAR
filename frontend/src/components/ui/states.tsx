import { AlertTriangle, RefreshCw, WifiOff, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";
import { Button } from "./button";

/** Empty state that teaches: what would appear here, and how to make it appear. */
export function EmptyState({
  icon: Icon,
  title,
  children,
  action,
  className,
}: {
  icon?: LucideIcon;
  title: string;
  children?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  return (
    <div className={cn("flex flex-col items-start gap-3 rounded-md border border-dashed border-line-strong px-5 py-6", className)}>
      {Icon ? <Icon className="size-5 text-ink-3" aria-hidden strokeWidth={1.75} /> : null}
      <div>
        <p className="font-medium text-ink">{title}</p>
        {children ? <div className="mt-1 max-w-[60ch] text-[13px] leading-5 text-ink-3">{children}</div> : null}
      </div>
      {action}
    </div>
  );
}

export interface ProblemLike {
  status?: number;
  code?: string;
  message: string;
  requestId?: string;
}

/** Error state naming the problem and the recovery. Never shows stack traces. */
export function ErrorState({
  error,
  onRetry,
  title,
  className,
}: {
  error: ProblemLike;
  onRetry?: () => void;
  title?: string;
  className?: string;
}) {
  const offline = error.status === 0;
  const notImplemented = error.status === 501;
  const Icon = offline ? WifiOff : AlertTriangle;
  const heading =
    title ??
    (offline
      ? "Can't reach the DECTOVAR API"
      : notImplemented
        ? "This part of the API isn't built yet"
        : error.status === 403
          ? "Your role can't see this"
          : "This didn't load");
  const recovery = offline
    ? "Check that the API is running on the configured address, then retry."
    : notImplemented
      ? "The endpoint exists in the contract but the server returns 501. Nothing is shown in its place."
      : error.status === 403
        ? "Ask an admin if you need access."
        : "Retry. If it keeps failing, quote the request id to whoever runs the server.";
  return (
    <div role="alert" className={cn("flex flex-col items-start gap-3 rounded-md border border-[oklch(0.66_0.215_22/0.3)] bg-[oklch(0.66_0.215_22/0.06)] px-5 py-5", className)}>
      <div className="flex items-start gap-3">
        <Icon className="mt-0.5 size-4.5 shrink-0 text-sev-critical" aria-hidden />
        <div>
          <p className="font-medium text-ink">{heading}</p>
          <p className="mt-1 max-w-[62ch] text-[13px] leading-5 text-ink-2">
            {error.message && !offline ? <span>{error.message} </span> : null}
            {recovery}
          </p>
          {error.requestId ? (
            <p className="mt-1.5 text-xs text-ink-3">
              Request id <code className="font-mono text-ink-2">{error.requestId}</code>
            </p>
          ) : null}
        </div>
      </div>
      {onRetry ? (
        <Button size="sm" variant="quiet" onClick={onRetry} icon={<RefreshCw className="size-3.5" aria-hidden />}>
          Retry
        </Button>
      ) : null}
    </div>
  );
}
