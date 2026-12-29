"use client";

import { Play, Square, Trash2 } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { OriginStamp } from "@/components/ui/origin";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { Segmented } from "@/components/ui/segmented";
import { SkeletonRows } from "@/components/ui/skeleton";
import { ErrorState } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { endpoints } from "@/lib/api/endpoints";
import { isApiError } from "@/lib/api/client";
import type { Run, Scenario, User } from "@/lib/api/types";
import { cn } from "@/lib/cn";
import { RUN_SPEEDS, type RunSpeed } from "@/lib/domain";
import { formatDurationS, formatInt, formatPercent, formatRelative } from "@/lib/format";
import { can, refusalReason } from "@/lib/roles";
import type { Resource } from "@/lib/api/use-resource";

const RUN_STATUS: Record<Run["status"], string> = { running: "Running", completed: "Completed", stopped: "Stopped", failed: "Failed" };

function mayControl(user: User | null, run: Run): boolean {
  return !!user && (user.role === "admin" || run.started_by.id === user.id);
}

function message(e: unknown, fallback: string): string {
  if (isApiError(e)) return e.status === 409 ? "Another run is in progress. Only one runs at a time." : e.message || fallback;
  return fallback;
}

export function ActiveRun({ run, user, onChanged }: { run: Run; user: User | null; onChanged: () => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState(false);
  const pct = Math.max(0, Math.min(1, run.progress));
  return (
    <div className="rounded-md border border-[oklch(0.8_0.09_305/0.4)] bg-origin-dim p-4" data-testid="active-run" data-origin={run.kind}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          <OriginStamp origin={run.kind} />
          <p className="mt-2 truncate text-[14px] font-medium text-ink">{run.scenario_name}</p>
          <p className="text-[12px] text-ink-3">
            {run.speed}× speed · started by {run.started_by.name}
          </p>
        </div>
        {mayControl(user, run) ? (
          <Button
            size="sm"
            variant="secondary"
            icon={<Square className="size-3.5" />}
            loading={busy}
            onClick={async () => {
              setBusy(true);
              try {
                await endpoints.stopRun(run.id);
                onChanged();
              } catch (e) {
                toast.push({ tone: "error", title: "Couldn't stop the run", body: message(e, "Try again.") });
              } finally {
                setBusy(false);
              }
            }}
          >
            Stop run
          </Button>
        ) : null}
      </div>
      <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-[oklch(1_0_0/0.07)]" role="progressbar" aria-label="Run progress" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct * 100)}>
        <div className="h-full rounded-full bg-origin transition-[width] duration-700 ease-out" style={{ width: `${pct * 100}%` }} />
      </div>
      <dl className="mt-3 grid grid-cols-3 gap-3 text-[12.5px]">
        <div>
          <dt className="text-ink-3">Progress</dt>
          <dd className="font-mono text-ink">{formatPercent(pct)}</dd>
        </div>
        <div>
          <dt className="text-ink-3">Events</dt>
          <dd className="font-mono text-ink">{formatInt(run.events_emitted)}</dd>
        </div>
        <div>
          <dt className="text-ink-3">Alerts</dt>
          <dd className="font-mono text-ink">{formatInt(run.alerts_created)}</dd>
        </div>
      </dl>
    </div>
  );
}

export function RunConsole({
  scenarios,
  runs,
  user,
  onChanged,
}: {
  scenarios: Resource<{ items: Scenario[] }> & { reload: () => void };
  runs: Run[] | undefined;
  user: User | null;
  onChanged: () => void;
}) {
  const toast = useToast();
  const [choice, setChoice] = useState<string>("multi_stage");
  const [speed, setSpeed] = useState<RunSpeed>(20);
  const [starting, setStarting] = useState(false);
  const [confirm, setConfirm] = useState<Run | null>(null);
  const [deleting, setDeleting] = useState(false);
  const active = runs?.find((r) => r.status === "running") ?? null;
  const allowed = can(user?.role, "runs");
  const list = scenarios.data?.items ?? [];
  const picked = list.find((s) => s.id === choice) ?? list[0];

  async function start() {
    if (!picked) return;
    setStarting(true);
    try {
      await endpoints.startRun(picked.id, speed);
      onChanged();
    } catch (e) {
      toast.push({ tone: "error", title: "The run didn't start", body: message(e, "Try again.") });
    } finally {
      setStarting(false);
    }
  }

  return (
    <Panel aria-labelledby="runs-title">
      <PanelHeader id="runs-title" title="Scenario runs" description="Replay a synthetic scenario through the real pipeline. Its events and alerts are stamped Simulation." />
      <PanelBody className="space-y-5">
        {active ? <ActiveRun run={active} user={user} onChanged={onChanged} /> : null}

        {scenarios.status === "error" && !scenarios.data ? (
          <ErrorState error={scenarios.error} onRetry={scenarios.reload} />
        ) : !scenarios.data ? (
          <SkeletonRows rows={5} />
        ) : (
          <fieldset>
            <legend className="mb-2 text-[13px] font-medium text-ink-2">Scenario</legend>
            <div className="space-y-1.5">
              {list.map((s) => (
                <label
                  key={s.id}
                  className={cn(
                    "flex cursor-pointer items-start gap-3 rounded-md border px-3 py-2.5 transition-colors has-[:focus-visible]:outline-2 has-[:focus-visible]:outline-cyan",
                    picked?.id === s.id ? "border-emerald/50 bg-emerald-dim" : "border-line hover:border-line-strong",
                  )}
                >
                  <input type="radio" name="scenario" value={s.id} checked={picked?.id === s.id} onChange={() => setChoice(s.id)} className="sr-only" />
                  <span className={cn("mt-1 size-3 shrink-0 rounded-full border-[1.5px]", picked?.id === s.id ? "border-emerald bg-emerald shadow-[inset_0_0_0_2px_var(--dv-panel)]" : "border-ink-4")} aria-hidden />
                  <span className="min-w-0 flex-1">
                    <span className="flex items-baseline justify-between gap-2">
                      <span className="text-[13.5px] font-medium text-ink">{s.name}</span>
                      <span className="shrink-0 font-mono text-[11.5px] text-ink-3">
                        {formatInt(s.events)} events · {formatDurationS(s.duration_s / speed)}
                      </span>
                    </span>
                    {picked?.id === s.id ? (
                      <>
                        <span className="mt-1 block text-[12.5px] leading-5 text-ink-3">{s.description}</span>
                        <span className="mt-1.5 flex flex-wrap gap-1">
                          {s.expected_rules.length ? (
                            s.expected_rules.map((r) => (
                              <span key={r} className="rounded-sm border border-line-strong px-1.5 py-px font-mono text-[11px] text-ink-2">
                                {r}
                              </span>
                            ))
                          ) : (
                            <span className="text-[12px] text-ink-3">No attack. Nothing should alert.</span>
                          )}
                        </span>
                      </>
                    ) : null}
                  </span>
                </label>
              ))}
            </div>
            {picked ? <p className="mt-2 text-[11.5px] leading-4 text-ink-3">{picked.source}. No packets are sent.</p> : null}
          </fieldset>
        )}

        <div className="flex flex-wrap items-center justify-between gap-3">
          <Segmented
            label="Replay speed"
            value={String(speed) as `${RunSpeed}`}
            onChange={(v) => setSpeed(Number(v) as RunSpeed)}
            options={RUN_SPEEDS.map((n) => ({ value: String(n) as `${RunSpeed}`, label: `${n}×`, title: `${n} times real time` }))}
          />
          <Button variant="primary" icon={<Play className="size-4" />} loading={starting} disabled={!allowed || !!active || !picked} onClick={start}>
            Start run
          </Button>
        </div>
        {!allowed ? (
          <p className="text-[12.5px] text-ink-3">{refusalReason("runs")}</p>
        ) : active ? (
          <p className="text-[12.5px] text-ink-3">One run at a time. Stop the current run or let it finish to start another.</p>
        ) : null}

        {runs && runs.length ? (
          <div>
            <h3 className="mb-2 text-[13px] font-medium text-ink-2">Recent runs</h3>
            <ul className="divide-y divide-line text-[12.5px]">
              {runs.slice(0, 6).map((r) => (
                <li key={r.id} className="flex items-center gap-3 py-2">
                  <OriginStamp origin={r.kind} size="xs" />
                  <span className="min-w-0 flex-1">
                    <span className="block truncate text-ink-2" title={r.scenario_name}>
                      {r.scenario_name}
                    </span>
                    <span className="text-ink-3">
                      {RUN_STATUS[r.status]} · {formatInt(r.events_emitted)} events · {formatInt(r.alerts_created)} alerts · {formatRelative(r.started_at)}
                    </span>
                    {r.error ? <span className="block text-sev-high">{r.error}</span> : null}
                  </span>
                  {r.status !== "running" && mayControl(user, r) ? (
                    <Button size="sm" variant="quiet" aria-label={`Delete run ${r.scenario_name}, ${formatRelative(r.started_at)}`} title="Delete this run and everything it produced" icon={<Trash2 className="size-3.5" />} onClick={() => setConfirm(r)} />
                  ) : null}
                </li>
              ))}
            </ul>
          </div>
        ) : null}
      </PanelBody>

      <Dialog
        open={!!confirm}
        onClose={() => setConfirm(null)}
        title="Delete this run?"
        description={
          confirm
            ? `${confirm.scenario_name}: ${formatInt(confirm.events_emitted)} events and ${formatInt(confirm.alerts_created)} alerts, with the incidents and assets only this run produced. Live data and other runs are not touched.`
            : undefined
        }
        footer={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              Keep run
            </Button>
            <Button
              variant="danger"
              loading={deleting}
              onClick={async () => {
                if (!confirm) return;
                setDeleting(true);
                try {
                  await endpoints.deleteRun(confirm.id);
                  setConfirm(null);
                  onChanged();
                  toast.push({ tone: "success", title: "Run deleted" });
                } catch (e) {
                  toast.push({ tone: "error", title: "Couldn't delete the run", body: message(e, "Try again.") });
                } finally {
                  setDeleting(false);
                }
              }}
            >
              Delete run
            </Button>
          </>
        }
      />
    </Panel>
  );
}
