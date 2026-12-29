"use client";

import type { ReactNode } from "react";
import { Wordmark } from "@/components/brand/logo";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { SessionProvider, useSession, loginHref } from "@/lib/session";
import { LiveProvider } from "@/lib/ws/provider";
import { Sidebar } from "./sidebar";
import { Topbar } from "./topbar";

function Gate({ children }: { children: ReactNode }) {
  const { state, reload } = useSession();
  if (state.status === "error") {
    return (
      <main id="main" tabIndex={-1} className="dv-grid flex min-h-dvh items-center justify-center px-6 outline-none">
        <div className="w-full max-w-md rounded-lg border border-line bg-panel p-6 shadow-panel">
          <Wordmark />
          <h1 className="mt-6 font-display text-xl font-semibold">{state.message}</h1>
          <p className="mt-2 text-sm leading-6 text-ink-2">
            Nothing is shown until the API answers, so you never look at stale or made-up data. Check that the backend is running, then retry.
          </p>
          <div className="mt-5 flex gap-2">
            <Button variant="primary" onClick={reload}>
              Retry
            </Button>
            <a className="inline-flex h-9.5 items-center px-3 text-sm text-ink-2 underline hover:text-ink" href={loginHref(null)}>
              Go to sign-in
            </a>
          </div>
        </div>
      </main>
    );
  }
  return <>{children}</>;
}

function Frame({ children }: { children: ReactNode }) {
  const { state, sessionEnded } = useSession();
  const ready = state.status === "signed-in";
  return (
    <LiveProvider enabled={ready} onSessionEnded={sessionEnded}>
      <div className="flex min-h-dvh">
        <Sidebar />
        <div className="flex min-w-0 flex-1 flex-col">
          <Topbar />
          <main id="main" tabIndex={-1} className="dv-grid flex-1 outline-none">
            {ready ? (
              children
            ) : (
              <div className="mx-auto max-w-[1600px] space-y-4 px-4 py-6 sm:px-6 lg:px-8" role="status" aria-label="Loading your session">
                <Skeleton className="h-8 w-64" />
                <Skeleton className="h-4 w-96 max-w-full" />
                <div className="grid gap-4 pt-4 md:grid-cols-3">
                  <Skeleton className="h-40" />
                  <Skeleton className="h-40" />
                  <Skeleton className="h-40" />
                </div>
              </div>
            )}
          </main>
        </div>
      </div>
    </LiveProvider>
  );
}

export function AppShell({ children }: { children: ReactNode }) {
  return (
    <SessionProvider>
      <Gate>
        <Frame>{children}</Frame>
      </Gate>
    </SessionProvider>
  );
}
