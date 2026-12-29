"use client";

import { AnimatePresence, motion } from "motion/react";
import { Check, ChevronDown } from "lucide-react";
import { useEffect, useId, useRef, useState, type KeyboardEvent } from "react";
import { cn } from "@/lib/cn";
import {
  ALERT_STATUS_LABEL,
  INCIDENT_STATUS_LABEL,
  type AlertStatus,
  type IncidentStatus,
} from "@/lib/domain";

/**
 * Work state, as a shape plus a word: the ring fills as the work closes.
 * open ○, in progress ◔/◑, done ●, dismissed ⊘. Never colour alone.
 */
type Stage = "open" | "working" | "held" | "done" | "dismissed" | "raised";

const ALERT_STAGE: Record<AlertStatus, Stage> = {
  open: "open",
  acknowledged: "working",
  escalated: "raised",
  resolved: "done",
  false_positive: "dismissed",
};

const INCIDENT_STAGE: Record<IncidentStatus, Stage> = {
  open: "open",
  investigating: "working",
  contained: "held",
  resolved: "done",
  closed: "done",
};

const STAGE_TONE: Record<Stage, string> = {
  open: "text-cyan",
  working: "text-[oklch(0.86_0.12_98)]",
  held: "text-[oklch(0.8_0.12_140)]",
  raised: "text-[oklch(0.8_0.09_305)]",
  done: "text-emerald",
  dismissed: "text-ink-3",
};

function StageGlyph({ stage }: { stage: Stage }) {
  return (
    <svg viewBox="0 0 12 12" className="size-3 shrink-0" aria-hidden>
      <circle cx="6" cy="6" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.5" />
      {stage === "working" ? <path d="M6 1.5 A4.5 4.5 0 0 1 10.5 6 L6 6Z" fill="currentColor" /> : null}
      {stage === "held" ? <path d="M6 1.5 A4.5 4.5 0 0 1 6 10.5Z" fill="currentColor" /> : null}
      {stage === "raised" ? <path d="M6 3.4 8.6 7.6H3.4Z" fill="currentColor" /> : null}
      {stage === "done" ? <circle cx="6" cy="6" r="3" fill="currentColor" /> : null}
      {stage === "dismissed" ? <path d="M2.9 9.1 9.1 2.9" stroke="currentColor" strokeWidth="1.5" /> : null}
    </svg>
  );
}

function StatusPill({ stage, label, className }: { stage: Stage; label: string; className?: string }) {
  return (
    <span
      className={cn(
        "inline-flex h-6 shrink-0 items-center gap-1.5 rounded-sm border border-line-strong bg-sunken px-2 text-xs font-medium whitespace-nowrap",
        STAGE_TONE[stage],
        className,
      )}
    >
      <StageGlyph stage={stage} />
      <span className="text-ink-2">{label}</span>
    </span>
  );
}

export function AlertStatusBadge({ status, className }: { status: AlertStatus; className?: string }) {
  return <StatusPill stage={ALERT_STAGE[status]} label={ALERT_STATUS_LABEL[status]} className={className} />;
}

export function IncidentStatusBadge({ status, className }: { status: IncidentStatus; className?: string }) {
  return <StatusPill stage={INCIDENT_STAGE[status]} label={INCIDENT_STATUS_LABEL[status]} className={className} />;
}

export interface StatusOption<T extends string> {
  value: T;
  label: string;
  hint?: string;
}

/**
 * "Change status": a menu button listing only the moves the contract allows from the
 * current state. Arrow keys move, Enter picks, Escape closes and returns focus.
 */
export function StatusMenu<T extends string>({
  current,
  currentLabel,
  options,
  onPick,
  busy = false,
  disabledReason,
  label = "Change status",
}: {
  current: T;
  currentLabel: string;
  options: StatusOption<T>[];
  onPick: (v: T) => void;
  busy?: boolean;
  disabledReason?: string | null;
  label?: string;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const btn = useRef<HTMLButtonElement>(null);
  const items = useRef<(HTMLButtonElement | null)[]>([]);
  const wrap = useRef<HTMLDivElement>(null);
  const menuId = useId();
  const disabled = busy || Boolean(disabledReason) || options.length === 0;

  useEffect(() => {
    if (!open) return;
    items.current[active]?.focus();
  }, [open, active]);

  useEffect(() => {
    if (!open) return;
    const onDown = (e: PointerEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onDown);
    return () => document.removeEventListener("pointerdown", onDown);
  }, [open]);

  function close(focus = true) {
    setOpen(false);
    if (focus) btn.current?.focus();
  }

  function onMenuKey(e: KeyboardEvent<HTMLDivElement>) {
    if (e.key === "Escape") {
      e.preventDefault();
      close();
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const d = e.key === "ArrowDown" ? 1 : -1;
      setActive((a) => (a + d + options.length) % options.length);
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      setActive(e.key === "Home" ? 0 : options.length - 1);
    } else if (e.key === "Tab") {
      close(false);
    }
  }

  return (
    <div ref={wrap} className="relative inline-flex flex-col items-start gap-1">
      <button
        ref={btn}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        disabled={disabled}
        title={disabledReason ?? (options.length === 0 ? `No move is allowed from ${currentLabel}` : undefined)}
        onClick={() => {
          setActive(0);
          setOpen((o) => !o);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" && !open) {
            e.preventDefault();
            setActive(0);
            setOpen(true);
          }
        }}
        className={cn(
          "inline-flex h-9.5 items-center gap-2 rounded-md border border-line-strong bg-raised px-3.5 text-sm font-medium text-ink",
          "transition-colors duration-150 hover:border-[oklch(1_0_0/0.22)] hover:bg-overlay disabled:opacity-45",
          "focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[var(--dv-line-focus)]",
        )}
      >
        {label}
        <ChevronDown className={cn("size-4 text-ink-3 transition-transform duration-200", open && "rotate-180")} aria-hidden />
      </button>
      <AnimatePresence>
        {open ? (
          <motion.div
            id={menuId}
            role="menu"
            aria-label={label}
            onKeyDown={onMenuKey}
            initial={{ opacity: 0, y: -4, filter: "blur(2px)" }}
            animate={{ opacity: 1, y: 0, filter: "blur(0px)" }}
            exit={{ opacity: 0, y: -4, transition: { duration: 0.1 } }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            className="dv-sleeve absolute top-full right-0 z-30 mt-1.5 w-64 rounded-md p-1 shadow-[0_12px_32px_-12px_oklch(0_0_0/0.7)] sm:left-0 sm:right-auto"
          >
            <p className="px-2.5 pt-1.5 pb-1 text-[11.5px] text-ink-3">
              From <span className="text-ink-2">{currentLabel}</span> you can move to
            </p>
            {options.map((o, i) => (
              <button
                key={o.value}
                ref={(el) => {
                  items.current[i] = el;
                }}
                type="button"
                role="menuitem"
                tabIndex={i === active ? 0 : -1}
                onClick={() => {
                  close();
                  onPick(o.value);
                }}
                onPointerEnter={() => setActive(i)}
                className="flex w-full items-start gap-2 rounded-sm px-2.5 py-2 text-left text-[13px] text-ink outline-none focus:bg-[oklch(1_0_0/0.07)] focus-visible:shadow-[inset_0_0_0_2px_var(--dv-line-focus)]"
              >
                <Check className={cn("mt-0.5 size-3.5 shrink-0", o.value === current ? "text-emerald" : "invisible")} aria-hidden />
                <span>
                  <span className="block font-medium">{o.label}</span>
                  {o.hint ? <span className="block text-[12px] leading-4 text-ink-3">{o.hint}</span> : null}
                </span>
              </button>
            ))}
          </motion.div>
        ) : null}
      </AnimatePresence>
      {disabledReason ? <span className="text-[12px] text-ink-3">{disabledReason}</span> : null}
    </div>
  );
}
