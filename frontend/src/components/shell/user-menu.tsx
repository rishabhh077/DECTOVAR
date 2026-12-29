"use client";

import Link from "next/link";
import { AnimatePresence, motion } from "motion/react";
import { ChevronDown, LogOut, UserRound } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { roleName } from "@/lib/roles";
import { useSession } from "@/lib/session";

function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  if (parts.length === 0) return "?";
  return (parts[0][0] + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase();
}

export function UserMenu() {
  const { user, signOut } = useSession();
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    const onDown = (e: MouseEvent) => {
      if (!root.current?.contains(e.target as Node)) setOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        button.current?.focus();
      }
    };
    document.addEventListener("mousedown", onDown);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDown);
      document.removeEventListener("keydown", onKey);
    };
  }, [open]);

  if (!user) return <span className="size-8 rounded-full bg-raised" aria-hidden />;

  return (
    <div ref={root} className="relative">
      <button
        ref={button}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={menuId}
        onClick={() => setOpen((o) => !o)}
        className="flex h-9 items-center gap-2 rounded-md pr-2 pl-1 text-ink-2 transition-colors hover:bg-[oklch(1_0_0/0.05)] hover:text-ink"
      >
        <span
          aria-hidden
          className="flex size-7 items-center justify-center rounded-full border border-line-strong bg-raised font-display text-[11px] font-bold text-ink"
        >
          {initials(user.name)}
        </span>
        <span className="sr-only">Account: </span>
        <span className="sr-only max-w-[16ch] truncate text-[13px] sm:not-sr-only">{user.name}</span>
        <ChevronDown className="size-3.5" aria-hidden />
      </button>
      <AnimatePresence>
        {open ? (
          <motion.div
            id={menuId}
            role="menu"
            aria-label="Account"
            initial={{ opacity: 0, y: -4, scale: 0.98 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            exit={{ opacity: 0, y: -4 }}
            transition={{ duration: 0.16, ease: [0.16, 1, 0.3, 1] }}
            className="absolute top-[calc(100%+6px)] right-0 z-50 w-64 origin-top-right rounded-md border border-line-strong bg-overlay p-1.5 shadow-float"
          >
            <div className="px-3 pt-2 pb-2.5">
              <p className="truncate text-sm font-medium text-ink">{user.name}</p>
              <p className="truncate text-[12.5px] text-ink-3">{user.email}</p>
              <p className="mt-1.5 text-[12px] text-ink-2">
                {roleName(user.role)}
                {user.is_demo ? " · demo account" : ""}
              </p>
            </div>
            <div className="my-1 border-t border-line" />
            <Link
              role="menuitem"
              href="/profile"
              onClick={() => setOpen(false)}
              className="flex h-9 items-center gap-2.5 rounded-sm px-3 text-[13.5px] text-ink-2 hover:bg-[oklch(1_0_0/0.05)] hover:text-ink focus-visible:bg-[oklch(1_0_0/0.05)]"
            >
              <UserRound className="size-4" aria-hidden />
              Profile
            </Link>
            <button
              role="menuitem"
              type="button"
              onClick={() => void signOut()}
              className="flex h-9 w-full items-center gap-2.5 rounded-sm px-3 text-left text-[13.5px] text-ink-2 hover:bg-[oklch(1_0_0/0.05)] hover:text-ink"
            >
              <LogOut className="size-4" aria-hidden />
              Sign out
            </button>
          </motion.div>
        ) : null}
      </AnimatePresence>
    </div>
  );
}
