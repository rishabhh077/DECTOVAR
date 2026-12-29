// @vitest-environment jsdom
import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it } from "vitest";
import { ToastProvider } from "@/components/ui/toast";
import type { Provider } from "@/lib/api/types";
import { ProviderCard } from "./intel-parts";

afterEach(cleanup);

// Fixture data for unit tests only; the screen shows what the API returns.
const base: Provider = {
  id: "spamhaus_drop",
  name: "Spamhaus DROP (The Spamhaus Project)",
  kind: "feed",
  state: "never_synced",
  indicators: null,
  last_success_at: null,
  last_error: null,
  stale_after_hours: 48,
  homepage: "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
  attribution: "DROP list © The Spamhaus Project SLU",
  data_as_of: null,
};
const show = (p: Partial<Provider>, canSync = false) =>
  render(
    <ToastProvider>
      <ProviderCard p={{ ...base, ...p }} canSync={canSync} onSynced={() => {}} />
    </ToastProvider>,
  );

describe("ProviderCard states", () => {
  it("never synced: says so, no count, never downloaded", () => {
    show({});
    expect(screen.getByText("Not downloaded yet")).toBeTruthy();
    expect(screen.getByText("never")).toBeTruthy();
  });
  it("ok: count and data date", () => {
    show({ state: "ok", indicators: 1402, last_success_at: "2026-12-29T18:40:00Z", data_as_of: "2026-12-29T18:00:00Z" });
    expect(screen.getByText("Current")).toBeTruthy();
    expect(screen.getByText("1,402")).toBeTruthy();
    expect(screen.queryByText("–")).toBeNull();
  });
  it("stale: labelled stale, the old count kept", () => {
    show({ state: "stale", indicators: 1402, last_success_at: "2026-12-25T10:00:00Z", data_as_of: "2026-12-25T09:00:00Z" });
    expect(screen.getByText("Stale")).toBeTruthy();
    expect(screen.getByText("1,402")).toBeTruthy();
  });
  it("error: shows the server's error text", () => {
    show({ state: "error", last_error: "HTTPStatusError: 503 from www.spamhaus.org" });
    expect(screen.getByText("Last sync failed")).toBeTruthy();
    expect(screen.getByText(/503 from www.spamhaus.org/)).toBeTruthy();
  });
  it("unconfigured lookup: explains the key, offers no sync", () => {
    show({ id: "abuseipdb", name: "AbuseIPDB", kind: "lookup", state: "unconfigured", attribution: null }, true);
    expect(screen.getByText("Not configured")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /Sync now/ })).toBeNull();
  });
  it("admins get Sync now on a feed, named for the feed", () => {
    show({}, true);
    expect(screen.getByRole("button", { name: "Sync now: Spamhaus DROP (The Spamhaus Project)" })).toBeTruthy();
  });
});
