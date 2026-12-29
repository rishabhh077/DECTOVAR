"use client";

import { useEffect, useState } from "react";
import { StatusDot } from "@/components/ui/status";
import { useLiveMessage } from "@/lib/ws/provider";

/** The demo has no live feed, and must not look as if it had one. */
export function ConnectionStatus() {
  const [last, setLast] = useState(0);
  const [playing, setPlaying] = useState(false);
  useLiveMessage("flows", () => {
    setLast(Date.now());
    setPlaying(true);
  });
  useEffect(() => {
    if (!playing) return;
    const t = setTimeout(() => setPlaying(false), 2000);
    return () => clearTimeout(t);
  }, [last, playing]);
  return (
    <span title="This page plays back a recording. It isn't connected to a network." role="status" aria-live="polite" data-testid="connection-status" data-state="recorded">
      <StatusDot state="idle" label={playing ? "Playing recording" : "Recorded demo"} className="text-[12.5px] whitespace-nowrap" />
    </span>
  );
}
