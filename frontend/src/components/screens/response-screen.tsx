"use client";

import { ClipboardCheck, Info } from "lucide-react";
import { useState } from "react";
import { ActionCard, EXECUTES_NOTHING } from "@/components/response/actions";
import { Page, PageHeader } from "@/components/shell/page";
import { Button, ButtonLink } from "@/components/ui/button";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { endpoints } from "@/lib/api/endpoints";
import type { ResponseAction } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { formatInt } from "@/lib/format";
import { can } from "@/lib/roles";
import { useSession } from "@/lib/session";
import { useQueryState } from "@/lib/use-query-state";
import { useLiveMessage } from "@/lib/ws/provider";

const PAGE = 25;
const QUEUES = ["proposed", "approved", "completed", "rejected", "all"] as const;
type Queue = (typeof QUEUES)[number];

const QUEUE_COPY: Record<Queue, { label: string; empty: string }> = {
  proposed: { label: "Awaiting approval", empty: "Nothing is waiting for a decision." },
  approved: { label: "To carry out", empty: "No approved action is waiting to be carried out." },
  completed: { label: "Carried out", empty: "Nothing has been recorded as carried out yet." },
  rejected: { label: "Rejected", empty: "No action has been rejected." },
  all: { label: "All", empty: "No action has been proposed yet." },
};

export function ResponseScreen() {
  const { user } = useSession();
  const me = user ? { id: user.id, role: user.role } : null;
  const [queue, setQueue] = useQueryState<Queue>("queue", "proposed", QUEUES);
  const [offset, setOffset] = useState(0);
  const list = useResource(`actions:${queue}:${offset}`, (s) =>
    endpoints.actions({ status: queue === "all" ? undefined : [queue as ResponseAction["status"]], limit: PAGE, offset }, s),
  );
  // Counts for the queue labels: one row each, totals only.
  const counts = useResource("action-counts", async (s) => {
    const [p, a] = await Promise.all([endpoints.actions({ status: ["proposed"], limit: 1 }, s), endpoints.actions({ status: ["approved"], limit: 1 }, s)]);
    return { proposed: p.total, approved: a.total };
  });
  useLiveMessage("action.updated", () => {
    list.reload();
    counts.reload();
  });
  const reload = () => {
    list.reload();
    counts.reload();
  };

  const admin = can(user?.role, "approve_action");
  const total = list.data?.total ?? 0;

  return (
    <Page className="max-w-[1180px]">
      <PageHeader
        title="Incident Response"
        description="Actions proposed on incidents, their approval, and the record that a person carried them out."
      >
        <div role="note" className="flex items-start gap-3 rounded-md border border-[oklch(0.82_0.12_212/0.3)] bg-[oklch(0.82_0.12_212/0.06)] px-4 py-3 text-[13.5px] leading-6 text-ink-2">
          <Info className="mt-1 size-4 shrink-0 text-cyan" aria-hidden />
          <p>
            <strong className="font-semibold text-ink">{EXECUTES_NOTHING.split(".")[0]}.</strong>
            {EXECUTES_NOTHING.slice(EXECUTES_NOTHING.indexOf(".") + 1)} Disruptive actions need an admin other than the person who proposed them.
            {admin ? "" : " You can propose and record actions; approving them needs the admin role."}
          </p>
        </div>
        <Segmented
          label="Queue"
          size="md"
          value={queue}
          onChange={(q) => {
            setQueue(q);
            setOffset(0);
          }}
          options={QUEUES.map((q) => ({
            value: q,
            label:
              q === "proposed" && counts.data
                ? `${QUEUE_COPY[q].label} (${formatInt(counts.data.proposed)})`
                : q === "approved" && counts.data
                  ? `${QUEUE_COPY[q].label} (${formatInt(counts.data.approved)})`
                  : QUEUE_COPY[q].label,
          }))}
          className="max-w-full flex-wrap"
        />
      </PageHeader>

      <Panel aria-labelledby="queue-title">
        <PanelHeader id="queue-title" title={QUEUE_COPY[queue].label} meta={list.data ? <span className="text-[12.5px] text-ink-3">{formatInt(total)}</span> : null} />
        <div className="px-5 pb-5">
          {list.status === "loading" ? (
            <SkeletonRows rows={4} />
          ) : list.status === "error" && !list.data ? (
            <ErrorState error={list.error} onRetry={list.reload} />
          ) : total === 0 ? (
            <EmptyState icon={ClipboardCheck} title={QUEUE_COPY[queue].empty}>
              Actions are proposed from an incident: open one, read its evidence and recommendations, then use Propose action.
              <div className="mt-3">
                <ButtonLink href="/incidents" variant="secondary" size="sm">
                  Go to incidents
                </ButtonLink>
              </div>
            </EmptyState>
          ) : (
            <ul className="space-y-3">
              {list.data?.items.map((a) => (
                <li key={a.id}>
                  <ActionCard action={a} me={me} onChanged={reload} />
                </li>
              ))}
            </ul>
          )}
        </div>
        {total > PAGE ? (
          <div className="flex items-center justify-between gap-3 border-t border-line px-5 py-3">
            <Button size="sm" variant="quiet" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
              Previous page
            </Button>
            <span className="text-[12.5px] text-ink-3">
              {offset + 1}–{Math.min(offset + PAGE, total)} of {total}
            </span>
            <Button size="sm" variant="quiet" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
              Next page
            </Button>
          </div>
        ) : null}
      </Panel>
    </Page>
  );
}
