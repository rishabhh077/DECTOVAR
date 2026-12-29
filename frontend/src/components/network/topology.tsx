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
  /** Worst open signal on this host: its links' max severity, or its risk band. */
  threat: Severity | null;
  role: "server" | "host" | "external" | "aggregate";
  selected: boolean;
  dim: boolean;
  label: boolean;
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

function worse(a: Severity | null, b: Severity | null): Severity | null {
  if (!a) return b;
  if (!b) return a;
  return SEVERITY_RANK[a] >= SEVERITY_RANK[b] ? a : b;
}

/** Host node: circle for internal, diamond for external, rounded square for an aggregate. Threat adds a ring and a halo. */
const HostNode = memo(function HostNode({ data }: NodeProps<Node<HostData>>) {
  const { node, size, selected, dim, threat, role, label } = data;
  const base = node.kind === "internal" ? "oklch(0.76 0.15 162 / 0.75)" : "oklch(0.82 0.12 212 / 0.7)";
  const stroke = threat ? SEV_VAR[threat] : base;
  const shape = node.kind === "external" ? "rotate-45 rounded-[3px]" : node.kind === "aggregate" ? "rounded-[5px]" : "rounded-full";
  return (
    <div
      className={cn("relative flex flex-col items-center transition-opacity duration-200", dim && "opacity-20")}
      data-threat={threat ?? "none"}
      title={`${node.ip}${node.label ? ` (${node.label})` : ""}: ${formatInt(node.flows)} flows, ${formatBytes(node.bytes)}${node.open_alerts ? `, ${node.open_alerts} open alerts` : ""}`}
    >
      <Handle type="target" position={Position.Top} className="!size-0 !min-h-0 !min-w-0 !border-0 !bg-transparent" />
      {threat ? (
        <span
          className="absolute top-1/2 left-1/2 block -translate-x-1/2 -translate-y-1/2 rounded-full"
          style={{ width: size + 18, height: size + 18, background: `radial-gradient(closest-side, color-mix(in oklch, ${stroke} 35%, transparent), transparent)` }}
          aria-hidden
        />
      ) : null}
      <span
        className={cn("relative block bg-panel", threat ? "border-2" : "border-[1.5px]", shape, selected && "ring-2 ring-cyan ring-offset-2 ring-offset-[var(--dv-sunken)]")}
        style={{ width: size, height: size, borderColor: stroke, background: role === "server" ? "color-mix(in oklch, var(--dv-emerald) 18%, var(--dv-panel))" : undefined }}
      />
      {label ? (
        <span
          className={cn(
            "pointer-events-none absolute top-[calc(100%+5px)] rounded-[3px] bg-[oklch(0.135_0.006_170/0.85)] px-1 font-mono text-[11.5px] whitespace-nowrap",
            threat ? "text-ink" : "text-ink-2",
          )}
        >
          {node.label ?? node.ip}
        </span>
      ) : null}
      <Handle type="source" position={Position.Bottom} className="!size-0 !min-h-0 !min-w-0 !border-0 !bg-transparent" />
    </div>
  );
});

const nodeTypes = { host: HostNode };

/**
 * Deterministic zoned layout, wide rather than round so it fills the panel:
 * servers (internal hosts with three or more inbound peers) at the core, other internal
 * hosts on an ellipse around them, external hosts and aggregates in two staggered columns
 * on the right, each ordered by where its peers sit so links run short and level.
 */
export function layoutTopology(nodes: TNode[], edges: TEdge[] = []): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  const nbrs = new Map<string, string[]>();
  const inbound = new Map<string, number>();
  for (const e of edges) {
    (nbrs.get(e.source) ?? nbrs.set(e.source, []).get(e.source)!).push(e.target);
    (nbrs.get(e.target) ?? nbrs.set(e.target, []).get(e.target)!).push(e.source);
    inbound.set(e.target, (inbound.get(e.target) ?? 0) + 1);
  }
  const internal = nodes.filter((n) => n.kind === "internal");
  const outer = nodes.filter((n) => n.kind !== "internal");
  const servers = internal.filter((n) => (inbound.get(n.id) ?? 0) >= 3).sort((a, b) => b.bytes - a.bytes || a.id.localeCompare(b.id)).slice(0, 8);
  const serverIds = new Set(servers.map((n) => n.id));
  const hosts = internal.filter((n) => !serverIds.has(n.id)).sort((a, b) => b.bytes - a.bytes || a.id.localeCompare(b.id));

  const CX = -160;
  // Core: servers on a small vertical ellipse (or the centre when there is one).
  servers.forEach((n, k) => {
    if (servers.length === 1) return pos.set(n.id, { x: CX, y: 0 });
    const a = -Math.PI / 2 + (2 * Math.PI * k) / servers.length;
    pos.set(n.id, { x: CX + Math.cos(a) * 90, y: Math.sin(a) * 120 });
  });
  // Ring: other internal hosts, ordered by the angle of the servers they talk to.
  const ringRx = Math.max(260, hosts.length * 9);
  const ringRy = 230;
  const angleOf = (id: string) => {
    const p = pos.get(id);
    return p ? Math.atan2(p.y, p.x - CX) : null;
  };
  const keyedHosts = hosts.map((n, k) => {
    const as = (nbrs.get(n.id) ?? []).map(angleOf).filter((a): a is number => a !== null);
    const a = as.length ? Math.atan2(as.reduce((t, v) => t + Math.sin(v), 0), as.reduce((t, v) => t + Math.cos(v), 0)) : (2 * Math.PI * k) / Math.max(1, hosts.length);
    return { n, a };
  });
  keyedHosts.sort((x, y) => x.a - y.a || x.n.id.localeCompare(y.n.id));
  const ringStart = keyedHosts.length ? keyedHosts[0].a : 0;
  keyedHosts.forEach(({ n }, k) => {
    const a = ringStart + (2 * Math.PI * k) / Math.max(1, keyedHosts.length);
    pos.set(n.id, { x: CX + Math.cos(a) * ringRx, y: Math.sin(a) * ringRy });
  });
  if (internal.length === 0 && outer.length) {
    // Nothing internal: externals alone, still in columns.
  }
  // Columns: externals ordered by the mean height of their internal peers.
  const meanY = (id: string) => {
    const ys = (nbrs.get(id) ?? []).map((x) => pos.get(x)?.y).filter((y): y is number => y !== undefined);
    return ys.length ? ys.reduce((t, y) => t + y, 0) / ys.length : 0;
  };
  const keyedOuter = outer.map((n) => ({ n, y: n.kind === "aggregate" ? Number.POSITIVE_INFINITY : meanY(n.id) }));
  keyedOuter.sort((a, b) => a.y - b.y || b.n.bytes - a.n.bytes || a.n.id.localeCompare(b.n.id));
  const colX = CX + ringRx + 220;
  const span = Math.max(2 * ringRy + 60, outer.length * 18);
  keyedOuter.forEach(({ n }, k) => {
    const y = outer.length === 1 ? 0 : -span / 2 + (span * k) / (outer.length - 1);
    pos.set(n.id, { x: colX + (k % 2 ? 90 : 0), y });
  });
  return pos;
}

export function TopologyGraph({ topology, height = 560 }: { topology: Topology; height?: number }) {
  const [selected, setSelected] = useState<string | null>(null);
  const [hovered, setHovered] = useState<string | null>(null);
  const focus = selected ?? hovered;

  const { nodes, edges, maxBytes, threats } = useMemo(() => {
    const pos = layoutTopology(topology.nodes, topology.edges);
    const maxFlows = Math.max(1, ...topology.nodes.map((n) => n.flows));
    const maxB = Math.max(1, ...topology.edges.map((e) => e.bytes));
    const inbound = new Map<string, number>();
    const edgeThreat = new Map<string, Severity | null>();
    for (const e of topology.edges) {
      inbound.set(e.target, (inbound.get(e.target) ?? 0) + 1);
      const sev = e.max_severity && isSeverity(e.max_severity) ? e.max_severity : null;
      edgeThreat.set(e.source, worse(edgeThreat.get(e.source) ?? null, sev));
      edgeThreat.set(e.target, worse(edgeThreat.get(e.target) ?? null, sev));
    }
    const near = new Set<string>();
    if (focus) {
      near.add(focus);
      for (const e of topology.edges) {
        if (e.source === focus) near.add(e.target);
        if (e.target === focus) near.add(e.source);
      }
    }
    let threatCount = 0;
    const ns: Node<HostData>[] = topology.nodes.map((n) => {
      const threat = n.open_alerts > 0 || n.risk_score >= 20 ? worse(edgeThreat.get(n.id) ?? null, riskSeverity(n.risk_score)) ?? "low" : null;
      if (threat) threatCount++;
      const role: HostData["role"] = n.kind === "internal" ? ((inbound.get(n.id) ?? 0) >= 3 ? "server" : "host") : n.kind === "aggregate" ? "aggregate" : "external";
      return {
        id: n.id,
        type: "host",
        position: pos.get(n.id) ?? { x: 0, y: 0 },
        zIndex: threat ? 2 : 1,
        data: {
          node: n,
          size: 10 + Math.round(14 * Math.sqrt(n.flows / maxFlows)) + (threat ? 4 : 0),
          threat,
          role,
          selected: n.id === selected,
          dim: !!focus && !near.has(n.id),
          label: focus ? near.has(n.id) : role === "server" || !!threat,
        },
        draggable: true,
        selectable: true,
      };
    });
    const es: Edge[] = topology.edges.map((e) => {
      const sev = e.max_severity && isSeverity(e.max_severity) ? e.max_severity : null;
      const touches = !focus || e.source === focus || e.target === focus;
      const w = sev ? 2.25 + 1.5 * Math.sqrt(e.bytes / maxB) : 0.6 + 1.6 * Math.sqrt(e.bytes / maxB);
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        type: "straight",
        zIndex: sev ? 1 : 0,
        style: {
          stroke: sev ? SEV_VAR[sev] : focus && touches ? "oklch(0.82 0.12 212 / 0.55)" : "oklch(0.82 0.12 212 / 0.13)",
          strokeWidth: w,
          opacity: touches ? 1 : 0.15,
        },
        focusable: false,
      };
    });
    // Threat links draw last, over ordinary traffic.
    es.sort((x, y) => (x.zIndex ?? 0) - (y.zIndex ?? 0));
    return { nodes: ns, edges: es, maxBytes: maxB, threats: threatCount };
  }, [topology, selected, focus]);

  const sel = selected ? topology.nodes.find((n) => n.id === selected) ?? null : null;
  const selEdges = sel ? topology.edges.filter((e) => e.source === sel.id || e.target === sel.id) : [];

  return (
    <div className="relative overflow-hidden rounded-md border border-line bg-sunken" style={{ height }}>
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        fitView
        fitViewOptions={{ padding: { top: "56px", bottom: "56px", left: "64px", right: "32px" } }}
        minZoom={0.3}
        maxZoom={2.5}
        onNodeClick={(_, n) => setSelected((s) => (s === n.id ? null : n.id))}
        onNodeMouseEnter={(_, n) => setHovered(n.id)}
        onNodeMouseLeave={() => setHovered(null)}
        onPaneClick={() => setSelected(null)}
        nodesConnectable={false}
        elementsSelectable
        aria-label="Network topology graph. A table of the same hosts and links is available."
      >
        <Background gap={16} size={1} color="oklch(1 0 0 / 0.05)" />
        <Controls showInteractive={false} position="bottom-left" />
      </ReactFlow>

      <div className="pointer-events-none absolute top-3 left-3 flex max-w-[calc(100%-24px)] flex-wrap gap-x-4 gap-y-1 rounded-sm bg-[oklch(0.135_0.006_170/0.85)] px-2.5 py-1.5 text-[11.5px] text-ink-3">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-full border-[1.5px] border-emerald bg-[color-mix(in_oklch,var(--dv-emerald)_18%,var(--dv-panel))]" aria-hidden /> Server
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2.5 rounded-full border-[1.5px] border-emerald/75" aria-hidden /> Internal host
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2 rotate-45 rounded-[2px] border-[1.5px] border-cyan/70" aria-hidden /> External
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-[3px] w-4 rounded-full bg-sev-high" aria-hidden /> Link with an alert, in its severity
        </span>
        <span>Size: flows · faint line: traffic (max {formatBytes(maxBytes)})</span>
      </div>
      <p className="pointer-events-none absolute bottom-3 left-16 max-w-[calc(100%-180px)] rounded-sm bg-[oklch(0.135_0.006_170/0.85)] px-2.5 py-1 text-[11.5px] text-ink-3">
        {threats ? `${threats} ${threats === 1 ? "host" : "hosts"} with open alerts or risk` : "No host has open alerts"} · hover or select a host to trace it
      </p>

      {sel ? (
        <aside className="dv-sleeve absolute top-12 right-3 w-[min(280px,calc(100%-24px))] rounded-md p-4" aria-live="polite">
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
