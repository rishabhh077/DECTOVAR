import Link from "next/link";
import { forwardRef, type ButtonHTMLAttributes, type ComponentProps, type ReactNode } from "react";
import { cn } from "@/lib/cn";
import { Spinner } from "./spinner";

type Variant = "primary" | "secondary" | "ghost" | "danger" | "quiet";
type Size = "sm" | "md" | "lg";

const base =
  "relative inline-flex select-none items-center justify-center gap-2 whitespace-nowrap font-medium " +
  "transition-[background-color,border-color,color,box-shadow,transform] duration-150 ease-out-expo " +
  "disabled:pointer-events-none disabled:opacity-45 active:translate-y-px " +
  "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--dv-line-focus)]";

const variants: Record<Variant, string> = {
  primary:
    "bg-emerald text-emerald-ink shadow-[0_1px_0_0_oklch(1_0_0/0.35)_inset,0_8px_20px_-10px_oklch(0.76_0.15_162/0.55)] " +
    "hover:bg-[oklch(0.8_0.15_162)]",
  secondary: "border border-line-strong bg-raised text-ink hover:border-[oklch(1_0_0/0.22)] hover:bg-overlay",
  ghost: "text-ink-2 hover:bg-[oklch(1_0_0/0.06)] hover:text-ink",
  quiet: "border border-line bg-transparent text-ink-2 hover:border-line-strong hover:text-ink",
  danger:
    "border border-[oklch(0.66_0.215_22/0.45)] bg-[oklch(0.66_0.215_22/0.14)] text-[oklch(0.86_0.09_22)] " +
    "hover:bg-[oklch(0.66_0.215_22/0.22)]",
};

const sizes: Record<Size, string> = {
  sm: "h-8 rounded-sm px-3 text-[13px]",
  md: "h-9.5 rounded-md px-4 text-sm",
  lg: "h-12 rounded-md px-6 text-[15px]",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
  loading?: boolean;
  icon?: ReactNode;
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "secondary", size = "md", loading = false, icon, className, children, disabled, type = "button", ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      className={cn(base, variants[variant], sizes[size], className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading ? <Spinner className="size-4" /> : icon}
      {children}
    </button>
  );
});

export interface ButtonLinkProps extends ComponentProps<typeof Link> {
  variant?: Variant;
  size?: Size;
  icon?: ReactNode;
}

export function ButtonLink({ variant = "secondary", size = "md", icon, className, children, ...rest }: ButtonLinkProps) {
  return (
    <Link className={cn(base, variants[variant], sizes[size], className)} {...rest}>
      {icon}
      {children}
    </Link>
  );
}

export function IconButton({
  label,
  className,
  children,
  variant = "ghost",
  ...rest
}: ButtonHTMLAttributes<HTMLButtonElement> & { label: string; variant?: Variant }) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      className={cn(base, variants[variant], "size-8 rounded-sm p-0", className)}
      {...rest}
    >
      {children}
    </button>
  );
}
