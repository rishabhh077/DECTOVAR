"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { motion } from "motion/react";
import { Wordmark } from "@/components/brand/logo";
import { cn } from "@/lib/cn";
import { NAV, isActive } from "./nav";

export function SidebarNav({ onNavigate, idPrefix = "rail" }: { onNavigate?: () => void; idPrefix?: string }) {
  const pathname = usePathname();
  return (
    <nav aria-label="Primary" className="flex flex-col gap-6">
      {NAV.map((group) => (
        <div key={group.label}>
          <p className="px-3 pb-1.5 text-[11px] font-semibold text-ink-3">{group.label}</p>
          <ul className="flex flex-col gap-0.5">
            {group.items.map((item) => {
              const active = isActive(pathname, item.href);
              const Icon = item.icon;
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    onClick={onNavigate}
                    aria-current={active ? "page" : undefined}
                    className={cn(
                      "group relative flex h-9 items-center gap-3 rounded-md px-3 text-[13.5px] transition-colors duration-150",
                      active ? "text-ink" : "text-ink-2 hover:bg-[oklch(1_0_0/0.04)] hover:text-ink",
                    )}
                  >
                    {active ? (
                      <motion.span
                        layoutId={`${idPrefix}-active`}
                        className="absolute inset-0 rounded-md border border-[oklch(0.76_0.15_162/0.22)] bg-[oklch(0.76_0.15_162/0.08)]"
                        transition={{ type: "spring", stiffness: 520, damping: 42 }}
                        aria-hidden
                      />
                    ) : null}
                    <Icon
                      className={cn("relative size-4 shrink-0", active ? "text-emerald" : "text-ink-3 group-hover:text-ink-2")}
                      strokeWidth={1.85}
                      aria-hidden
                    />
                    <span className="relative truncate">{item.label}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </div>
      ))}
    </nav>
  );
}

export function Sidebar() {
  return (
    <aside aria-label="Sidebar" className="sticky top-0 hidden h-dvh w-[248px] shrink-0 flex-col border-r border-line bg-rail lg:flex">
      <div className="flex h-15 items-center px-5">
        <Link href="/command" className="flex items-center rounded-sm" aria-label="DECTOVAR, Command Centre">
          <Wordmark />
        </Link>
      </div>
      <div className="flex-1 overflow-y-auto px-3 pt-3 pb-6">
        <SidebarNav />
      </div>
      <div className="border-t border-line px-5 py-3.5 text-[11.5px] leading-4 text-ink-3">
        DECTOVAR records and recommends. People carry out every response action.
      </div>
    </aside>
  );
}
