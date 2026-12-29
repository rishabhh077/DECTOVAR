"use client";

import {
  Background,
  Controls,
  Handle,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { memo, useMemo, useState } from "react";
import { SeverityBadge } from "@/components/ui/severity";
import type { Topology } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { formatBytes, formatInt } from "@/lib/format";
import { isSeverity, SEVERITY_RANK, type Severity } from "@/lib/domain";

type TNode = Topology["nodes"][number];
type TEdge = Topology["edges"][number];

interface HostData extends Record<string, unknown> {
  node: TNode;
  size: number;
  selected: boolean;
  dim: boolean;
}

const SEV_VAR: Record<Severity, string> = {
  info: "var(--dv-sev-info)",
  low: "var(--dv-sev-low)",
  medium: "var(--dv-sev-medium)",
  high: "var(--dv-sev-high)",
  critical: "var(--dv-sev-critical)",
};

function riskSeverity(score: number): Severity | null {
  if (score >= 85) return "critical";
  if (score >= 65) return "high";
  if (score >= 40) return "medium";
  if (score >= 20) return "low";
  return null;
}

/** Host node: circle for internal, diamond for external, rounded square for an aggregate. */
const HostNode = memo(function HostNode({ data }: NodeProps<Node<HostData>>) {
  const { node, size, selected, dim } = data;
  const sev = riskSeverity(node.risk_score);
  const stroke = sev ? SEV_VAR[sev] : node.kind === "external" ? "var(--dv-cyan)" : "var(--dv-emerald)";
  const shape =
    node.kind === "external" ? "rotate-45 rounded-[3px]" : node.kind === "aggregate" ? "rounded-[5px]" : "rounded-full";
  return (
    <div className={cn("relative flex flex-col items-center transition-opacity duration-200", dim && "opacity-25")}>
      <Handle type="target" position={Position.Top} className="!size-0 !min-h-0 !min-w-0 !border-0 !bg-transparent" />
      <span
        className={cn("block border-[1.5px] bg-panel", shape, selected && "ring-2 ring-cyan ring-offset-2 ring-offset-[var(--dv-ground)]")}
        style={{ width: size, height: size, borderColor: stroke, boxShadow: node.open_alerts > 0 ? `0 0 0 3px oklch(0 0 0 / 0.4), 0 0 0 4px ${stroke}` : undefined }}
      />
      <span className="pointer-events-none absolute top-[calc(100%+4px)] font-mono text-[10.5px] whitespace-nowrap text-ink-2">
        {node.label ?? node.ip}
      </span>
      <Handle type="source" position={Position.Bottom} className="!size-0 !min-h-0 !min-w-0 !border-0 !bg-transparent" />
    </div>
  );
});

const nodeTypes = { host: HostNode };

/**
 * Deterministic concentric layout. Busiest-in internal hosts (servers) sit on the inner ring,
 * other internal hosts on the middle rings, externals and aggregates on the outer ring.
 * Each outer ring is ordered by the mean angle of its neighbours on the rings inside it,
 * so links stay short instead of crossing the centre.
 */
export function layoutTopology(nodes: TNode[], edges: TEdge[] = []): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  const angle = new Map<string, number>();
  const nbrs = new Map<string, string[]>();
  const inbound = new Map<string, number>();
  for (const e of edges) {
    (nbrs.get(e.source) ?? nbrs.set(e.source, []).get(e.source)!).push(e.target);
    (nbrs.get(e.target) ?? nbrs.set(e.target, []).get(e.target)!).push(e.source);
    inbound.set(e.target, (inbound.get(e.target) ?? 0) + 1);
  }
  const internal = nodes.filter((n) => n.kind === "internal");
  const outer = nodes.filter((n) => n.kind !== "internal");
  const servers = internal.filter((n) => (inbound.get(n.id) ?? 0) >= 3).sort((a, b) => b.bytes - a.bytes).slice(0, 8);
  const serverIds = new Set(servers.map((n) => n.id));
  const rest = internal.filter((n) => !serverIds.has(n.id)).sort((a, b) => b.bytes - a.bytes);
  const rings: TNode[][] = [];
  if (servers.length) rings.push(servers);
  for (let i = 0, cap = 16; i < rest.length; i += cap, cap += 8) rings.push(rest.slice(i, i + cap));
  if (outer.length) rings.push(outer);

  const meanAngle = (id: string): number | null => {
    const as = (nbrs.get(id) ?? []).map((n) => angle.get(n)).filter((a): a is number => a !== undefined);
    if (!as.length) return null;
    return Math.atan2(as.reduce((t, a) => t + Math.sin(a), 0), as.reduce((t, a) => t + Math.cos(a), 0));
  };

  let radius = rings[0] && rings[0].length === 1 ? 0 : 110;
  rings.forEach((ring, r) => {
    if (r > 0) {
      // Order by where the neighbours already sit; unattached nodes keep their bytes order.
      const keyed = ring.map((n, k) => ({ n, a: meanAngle(n.id) ?? -Math.PI / 2 + (2 * Math.PI * k) / ring.length }));
      keyed.sort((x, y) => x.a - y.a);
      ring = keyed.map((x) => x.n);
      // Keep neighbouring labels apart: about 46 units of arc per node.
      radius = Math.max(radius + (r === rings.length - 1 && outer.length ? 170 : 130), (ring.length * 46) / (2 * Math.PI));
    }
    const offset = r > 0 ? (meanAngle(ring[0].id) ?? -Math.PI / 2) : -Math.PI / 2;
    ring.forEach((n, k) => {
      const a = offset + (2 * Math.PI * k) / Math.max(1, ring.length);
      angle.set(n.id, a);
      pos.set(n.id, { x: Math.cos(a) * radius, y: Math.sin(a) * radius });
    });
  });
  return pos;
}

export function TopologyGraph({ topology, height = 520 }: { topology: Topology; height?: number }) {
  const [selected, setSelected] = useState<string | null>(null);

  const { nodes, edges, maxBytes } = useMemo(() => {
    const pos = layoutTopology(topology.nodes, topology.edges);
    const maxFlows = Math.max(1, ...topology.nodes.map((n) => n.flows));
    const maxB = Math.max(1, ...topology.edges.map((e) => e.bytes));
    const neighbours = new Set<string>();
    if (selected) {
      neighbours.add(selected);
      for (const e of topology.edges) {
        if (e.source === selected) neighbours.add(e.target);
        if (e.target === selected) neighbours.add(e.source);
      }
    }
    const ns: Node<HostData>[] = topology.nodes.map((n) => ({
      id: n.id,
      type: "host",
      position: pos.get(n.id) ?? { x: 0, y: 0 },
      data: {
        node: n,
        size: 10 + Math.round(12 * Math.sqrt(n.flows / maxFlows)),
        selected: n.id === selected,
        dim: !!selected && !neighbours.has(n.id),
      },
      draggable: true,
      selectable: true,
    }));
    const es: Edge[] = topology.edges.map((e) => {
      const sev = e.max_severity && isSeverity(e.max_severity) ? e.max_severity : null;
      const touches = !selected || e.source === selected || e.target === selected;
      const w = 0.6 + 2.6 * Math.sqrt(e.bytes / maxB);
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: "straight",
        style: {
          stroke: sev ? SEV_VAR[sev] : "oklch(0.82 0.12 212 / 0.2)",
          strokeWidth: w,
          opacity: touches ? 1 : 0.06,
        },
        focusable: false,
      };
    });
    return { nodes: ns, edges: es, maxBytes: maxB };
  }, [topology, selected]);

  const sel = selected ? topology.nodes.find((n) => n.id === selected) ?? null : null;
  const selEdges = sel ? topology.edges.filter((e) => e.source === sel.id || e.target === sel.id) : [];

  return (
    <div className="relative overflow-hidden rounded-md border border-line bg-sunken" style={{ height }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: 0.18 }}
        minZoom={0.3}
        maxZoom={2.5}
        onNodeClick={(_, n) => setSelected((s) => (s === n.id ? null : n.id))}
        onPaneClick={() => setSelected(null)}
        proOptions={{ hideAttribution: true }}
        nodesConnectable={false}
        elementsSelectable
        aria-label="Network topology graph. A table of the same hosts and links is available."
      >
        <Background gap={16} size={1} color="oklch(1 0 0 / 0.05)" />
        <Controls showInteractive={false} position="bottom-left" />
      </ReactFlow>

      <div className="pointer-events-none absolute top-3 left-3 flex flex-wrap gap-x-4 gap-y-1 rounded-sm bg-[oklch(0.135_0.006_170/0.8)] px-2.5 py-1.5 text-[11.5px] text-ink-3">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-full border-[1.5px] border-emerald" aria-hidden /> Internal
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2 rotate-45 rounded-[2px] border-[1.5px] border-cyan" aria-hidden /> External
        </span>
        <span>Size: flows · Line: bytes (max {formatBytes(maxBytes)})</span>
      </div>

      {sel ? (
        <aside className="dv-sleeve absolute top-3 right-3 w-[min(280px,calc(100%-24px))] rounded-md p-4" aria-live="polite">
          <p className="font-mono text-[13px] text-ink">{sel.ip}</p>
          <p className="mt-0.5 text-[12px] text-ink-3 capitalize">
            {sel.kind}
            {sel.label ? ` · ${sel.label}` : ""}
          </p>
          <dl className="mt-3 grid grid-cols-2 gap-x-4 gap-y-2 text-[12.5px]">
            <div>
              <dt className="text-ink-3">Flows</dt>
              <dd className="font-mono text-ink">{formatInt(sel.flows)}</dd>
            </div>
            <div>
              <dt className="text-ink-3">Bytes</dt>
              <dd className="font-mono text-ink">{formatBytes(sel.bytes)}</dd>
            </div>
            <div>
              <dt className="text-ink-3">Open alerts</dt>
              <dd className="font-mono text-ink">{formatInt(sel.open_alerts)}</dd>
            </div>
            <div>
              <dt className="text-ink-3">Risk</dt>
              <dd className="font-mono text-ink">{Math.round(sel.risk_score)}</dd>
            </div>
          </dl>
          <p className="mt-3 text-[12px] text-ink-3">{selEdges.length} links</p>
          {selEdges.some((e) => e.max_severity) ? (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {Array.from(new Set(selEdges.map((e) => e.max_severity).filter((s): s is Severity => !!s && isSeverity(s))))
                .sort((a, b) => SEVERITY_RANK[b] - SEVERITY_RANK[a])
                .map((s) => (
                  <SeverityBadge key={s} severity={s} />
                ))}
            </div>
          ) : null}
        </aside>
      ) : null}
    </div>
  );
}

export function TopologyTable({ topology }: { topology: Topology }) {
  const byId = new Map(topology.nodes.map((n) => [n.id, n]));
  const nodes = [...topology.nodes].sort((a, b) => b.bytes - a.bytes);
  const edges: TEdge[] = [...topology.edges].sort((a, b) => b.bytes - a.bytes);
  return (
    <div className="grid gap-6 xl:grid-cols-2">
      <table className="w-full border-collapse text-[13px]">
        <caption className="pb-2 text-left text-[12.5px] font-medium text-ink-3">Hosts ({nodes.length})</caption>
        <thead>
          <tr className="text-left text-[12px] text-ink-3">
            <th scope="col" className="py-2 font-medium">Address</th>
            <th scope="col" className="py-2 font-medium">Kind</th>
            <th scope="col" className="py-2 text-right font-medium">Flows</th>
            <th scope="col" className="py-2 text-right font-medium">Bytes</th>
            <th scope="col" className="py-2 text-right font-medium">Alerts</th>
          </tr>
        </thead>
        <tbody>
          {nodes.map((n) => (
            <tr key={n.id} className="border-t border-line">
              <td className="py-2 font-mono text-ink">{n.label ? `${n.label} (${n.ip})` : n.ip}</td>
              <td className="py-2 text-ink-2 capitalize">{n.kind}</td>
              <td className="py-2 text-right font-mono text-ink-2">{formatInt(n.flows)}</td>
              <td className="py-2 text-right font-mono text-ink-2">{formatBytes(n.bytes)}</td>
              <td className="py-2 text-right font-mono text-ink-2">{formatInt(n.open_alerts)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <table className="w-full border-collapse text-[13px]">
        <caption className="pb-2 text-left text-[12.5px] font-medium text-ink-3">Links ({edges.length})</caption>
        <thead>
          <tr className="text-left text-[12px] text-ink-3">
            <th scope="col" className="py-2 font-medium">From → to</th>
            <th scope="col" className="py-2 font-medium">Protocols</th>
            <th scope="col" className="py-2 text-right font-medium">Bytes</th>
            <th scope="col" className="py-2 text-right font-medium">Worst alert</th>
          </tr>
        </thead>
        <tbody>
          {edges.map((e) => (
            <tr key={e.id} className="border-t border-line">
              <td className="py-2 font-mono text-[12.5px] text-ink">
                {byId.get(e.source)?.ip ?? e.source} → {byId.get(e.target)?.ip ?? e.target}
              </td>
              <td className="py-2 text-ink-2 uppercase">{e.protocols.join(", ")}</td>
              <td className="py-2 text-right font-mono text-ink-2">{formatBytes(e.bytes)}</td>
              <td className="py-2 text-right">{e.max_severity && isSeverity(e.max_severity) ? <SeverityBadge severity={e.max_severity} /> : <span className="text-ink-3">none</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
