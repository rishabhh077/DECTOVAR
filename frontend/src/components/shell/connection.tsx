"use client";

import { StatusDot, type Health } from "@/components/ui/status";
import { useLive } from "@/lib/ws/provider";
import type { SocketState } from "@/lib/ws/socket";

const MAP: Record<SocketState, { health: Health; label: string; title: string }> = {
  idle: { health: "idle", label: "Live feed idle", title: "Not connected to the live feed." },
  connecting: { health: "connecting", label: "Connecting", title: "Opening the live feed." },
  open: { health: "operational", label: "Live feed", title: "Receiving live notifications. Lists still load from the API." },
  reconnecting: { health: "degraded", label: "Reconnecting", title: "The live feed dropped. Data will reload when it reconnects." },
  offline: { health: "offline", label: "Offline", title: "The API can't be reached. Data on screen may be out of date." },
  refused: { health: "offline", label: "Feed refused", title: "The server refused this page's origin (4403). Check ALLOWED_ORIGINS." },
};

export function ConnectionStatus() {
  const { state } = useLive();
  const m = MAP[state];
  return (
    <span title={m.title} role="status" aria-live="polite" data-testid="connection-status" data-state={state}>
      <StatusDot state={m.health} label={m.label} className="text-[12.5px] whitespace-nowrap" />
    </span>
  );
}
