"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

export const FULL_APP = "https://github.com/rishabhh077/DECTOVAR#quick-start";

/** On every page of the demo: what this is, and where the real thing is. */
export function DemoBanner() {
  const live = usePathname().startsWith("/live");
  return (
    <aside
      aria-label="About this demo"
      data-testid="demo-banner"
      className="flex flex-wrap items-center gap-x-6 gap-y-2 border-b border-line-strong bg-origin-dim px-4 py-2.5 text-[13px] leading-5 text-ink-2 sm:px-6 lg:px-8"
    >
      <p className="min-w-0 flex-1 basis-80">
        <strong className="font-semibold text-ink">Recorded demo.</strong> A real DECTOVAR run on simulated traffic, played back in your
        browser. Times are moved to now, and changes aren&apos;t saved.
      </p>
      <p className="flex flex-wrap gap-x-5 gap-y-1">
        {live ? (
          <span className="text-ink">Choose Start run to play the attack.</span>
        ) : (
          <Link href="/live" className="font-medium text-ink underline underline-offset-4 hover:no-underline">
            Play the attack
          </Link>
        )}
        <a href={FULL_APP} className="text-ink underline underline-offset-4 hover:no-underline">
          Get the full app
        </a>
      </p>
    </aside>
  );
}
