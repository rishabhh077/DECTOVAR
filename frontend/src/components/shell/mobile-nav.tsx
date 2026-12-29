"use client";

import { Menu, X } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Wordmark } from "@/components/brand/logo";
import { IconButton } from "@/components/ui/button";
import { SidebarNav } from "./sidebar";

/** Below lg, the rail becomes a drawer on the native <dialog> (focus trap and Escape for free). */
export function MobileNav() {
  const [open, setOpen] = useState(false);
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);

  return (
    <>
      <IconButton label="Open navigation" className="lg:hidden" onClick={() => setOpen(true)}>
        <Menu className="size-4.5" aria-hidden />
      </IconButton>
      <dialog
        ref={ref}
        onClose={() => setOpen(false)}
        onClick={(e) => {
          if (e.target === ref.current) setOpen(false);
        }}
        aria-label="Navigation"
        className="m-0 h-dvh max-h-dvh w-[min(300px,86vw)] max-w-none bg-transparent p-0 text-ink backdrop:bg-[oklch(0.1_0.005_170/0.65)] open:animate-[dv-drawer_220ms_cubic-bezier(0.16,1,0.3,1)]"
      >
        <div className="flex h-full flex-col border-r border-line-strong bg-rail">
          <div className="flex h-15 items-center justify-between px-4">
            <Wordmark />
            <IconButton label="Close navigation" onClick={() => setOpen(false)}>
              <X className="size-4.5" aria-hidden />
            </IconButton>
          </div>
          <div className="flex-1 overflow-y-auto px-3 pt-2 pb-6">
            <SidebarNav idPrefix="drawer" onNavigate={() => setOpen(false)} />
          </div>
        </div>
      </dialog>
    </>
  );
}
