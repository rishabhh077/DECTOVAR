import { OriginStamp } from "@/components/ui/origin";
import type { Flow } from "@/lib/api/types";
import { formatBytes, formatClock, formatDurationMs, formatEndpoint } from "@/lib/format";
import { ScrollRegion } from "@/components/ui/scroll-region";

export const CONN_STATE_MEANING: Record<string, string> = {
  S0: "Connection attempt, no reply",
  SF: "Normal establishment and close",
  REJ: "Attempt rejected",
  RSTO: "Established, originator reset",
  RSTR: "Established, responder reset",
  OTH: "No SYN seen; midstream traffic",
};

/**
 * Flows as text, newest first. The origin stamp leads every row in a column that stays put
 * when the table scrolls sideways (D12), so no row can be read without its origin.
 */
export function FlowTable({ flows, caption, compact = false }: { flows: Flow[]; caption: string; compact?: boolean }) {
  return (
    <ScrollRegion label={`${caption}, scrolls sideways`} className="overflow-x-auto">
      <table className="w-full min-w-[680px] border-collapse text-[13px] [&_td]:whitespace-nowrap [&_th]:whitespace-nowrap">
        <caption className="sr-only">{caption}</caption>
        <thead>
          <tr className="text-left text-[12px] text-ink-3">
            <th scope="col" className="sticky left-0 z-[1] bg-panel py-2 pr-3 font-medium">Origin · event time (UTC)</th>
            <th scope="col" className="py-2 pr-3 font-medium">Source</th>
            <th scope="col" className="py-2 pr-3 font-medium">Destination</th>
            <th scope="col" className="py-2 pr-3 font-medium">Service</th>
            <th scope="col" className="py-2 pr-3 font-medium">State</th>
            <th scope="col" className={compact ? "py-2 text-right font-medium" : "py-2 pr-3 text-right font-medium"}>Out / in</th>
            {compact ? null : <th scope="col" className="py-2 text-right font-medium">Duration</th>}
          </tr>
        </thead>
        <tbody>
          {flows.map((f) => (
            <tr key={f.id} className="border-t border-line align-middle" data-origin={f.origin}>
              <td className="sticky left-0 z-[1] bg-panel py-2 pr-3">
                <span className="flex items-center gap-2">
                  <OriginStamp origin={f.origin} showLive size="xs" />
                  <span className="font-mono text-[12.5px] text-ink-3">{formatClock(f.ts)}</span>
                </span>
              </td>
              <td className="py-2 pr-3 font-mono text-[12.5px] text-ink">{formatEndpoint(f.src_ip, f.src_port)}</td>
              <td className="py-2 pr-3 font-mono text-[12.5px] text-ink">{formatEndpoint(f.dst_ip, f.dst_port)}</td>
              <td className="py-2 pr-3 text-ink-2">
                <span className="uppercase">{f.protocol}</span>
                {f.service ? <span className="text-ink-3"> · {f.service}</span> : null}
              </td>
              <td className="py-2 pr-3 font-mono text-[12.5px] text-ink-2" title={CONN_STATE_MEANING[f.conn_state]}>
                {f.conn_state}
              </td>
              <td className={compact ? "py-2 text-right font-mono text-[12.5px] text-ink-2" : "py-2 pr-3 text-right font-mono text-[12.5px] text-ink-2"}>
                {formatBytes(f.bytes_out)} / {formatBytes(f.bytes_in)}
              </td>
              {compact ? null : <td className="py-2 text-right font-mono text-[12.5px] text-ink-3">{formatDurationMs(f.duration_ms)}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </ScrollRegion>
  );
}
