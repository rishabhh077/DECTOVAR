"use client";

import { useRouter } from "next/navigation";
import { Wordmark } from "@/components/brand/logo";
import { Button } from "@/components/ui/button";
import { FULL_APP } from "@/demo/banner";
import { api } from "@/lib/api/client";

/** Where "Sign out" leads in the demo. No email or password fields: a public page must not invite real ones. */
export default function DemoLeft() {
  const router = useRouter();
  return (
    <main id="main" className="dv-grid flex min-h-dvh items-center justify-center px-6">
      <div className="w-full max-w-md rounded-lg border border-line bg-panel p-6 shadow-panel">
        <Wordmark />
        <h1 className="mt-6 font-display text-xl font-semibold">You&apos;ve left the recorded demo</h1>
        <p className="mt-2 text-sm leading-6 text-ink-2">The full app has a sign-in page here. The demo has no accounts, so there is nothing to sign in to.</p>
        <div className="mt-5 flex flex-wrap items-center gap-4">
          <Button variant="primary" onClick={() => void api.post("/auth/demo").then(() => router.replace("/command"))}>
            Open the demo again
          </Button>
          <a href={FULL_APP} className="text-sm text-ink-2 underline underline-offset-4 hover:text-ink">
            Get the full app
          </a>
        </div>
      </div>
    </main>
  );
}
