"use client";

import { useCallback, useState } from "react";
import { useToast } from "@/components/ui/toast";
import { isApiError } from "@/lib/api/client";

/**
 * Runs one write at a time and reports its outcome as a toast. A 409 means the record
 * moved on elsewhere (another analyst, or correlation): say so and reload, never retry blindly.
 */
export function useAct(reload: () => void) {
  const toast = useToast();
  const [busy, setBusy] = useState<string | null>(null);

  const act = useCallback(
    async <T,>(name: string, fn: () => Promise<T>, done?: { title: string; body?: string } | ((r: T) => { title: string; body?: string })): Promise<T | null> => {
      setBusy(name);
      try {
        const r = await fn();
        if (done) toast.push({ tone: "success", ...(typeof done === "function" ? done(r) : done) });
        reload();
        return r;
      } catch (e) {
        if (isApiError(e) && e.status === 409) {
          const d = e.details as { from?: string; to?: string } | undefined;
          toast.push({
            tone: "error",
            title: "That change isn't allowed from the current state",
            body: d?.from && d?.to ? `The API refused ${d.from} → ${d.to.replace("_", " ")}. The page has been refreshed.` : `${e.message} The page has been refreshed.`,
          });
          reload();
        } else if (isApiError(e) && e.status === 403) {
          toast.push({ tone: "error", title: "Your role can't do that", body: e.message });
        } else {
          toast.push({ tone: "error", title: "That didn't go through", body: e instanceof Error ? e.message : undefined });
        }
        return null;
      } finally {
        setBusy(null);
      }
    },
    [reload, toast],
  );

  return { act, busy };
}
