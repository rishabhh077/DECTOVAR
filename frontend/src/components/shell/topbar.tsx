"use client";

import { usePathname } from "next/navigation";
import { ConnectionStatus } from "./connection";
import { MobileNav } from "./mobile-nav";
import { titleFor } from "./nav";
import { UserMenu } from "./user-menu";
import { LogoMark } from "@/components/brand/logo";
import { useSession } from "@/lib/session";

export function Topbar() {
  const pathname = usePathname();
  const { user } = useSession();
  return (
    <header className="dv-sleeve sticky top-0 z-40 flex h-15 items-center gap-3 border-x-0 border-t-0 px-4 shadow-none sm:px-6">
      <MobileNav />
      <LogoMark className="size-5.5 lg:hidden" />
      <p className="min-w-0 truncate text-[13px] text-ink-3">
        <span className="hidden sm:inline">DECTOVAR / </span>
        <span className="text-ink-2">{titleFor(pathname)}</span>
      </p>
      <div className="ml-auto flex items-center gap-4">
        {user?.is_demo ? (
          <span className="hidden rounded-sm border border-line-strong px-2 py-0.5 text-[11.5px] text-ink-2 md:inline">
            Demo account
          </span>
        ) : null}
        <ConnectionStatus />
        <UserMenu />
      </div>
    </header>
  );
}
