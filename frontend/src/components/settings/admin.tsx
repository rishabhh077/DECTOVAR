"use client";

import { Check, Copy, KeyRound, Plus, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { DataTable } from "@/components/charts/chart-frame";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { Field, Input, Select, useFieldId } from "@/components/ui/field";
import { Segmented } from "@/components/ui/segmented";
import { SkeletonRows } from "@/components/ui/skeleton";
import { EmptyState, ErrorState } from "@/components/ui/states";
import { StatusDot, type Health } from "@/components/ui/status";
import { useToast } from "@/components/ui/toast";
import { isApiError, toProblem } from "@/lib/api/client";
import { endpoints } from "@/lib/api/endpoints";
import type { AuditEntry, Sensor, User } from "@/lib/api/types";
import { useResource } from "@/lib/api/use-resource";
import { ROLES, WINDOWS, WINDOW_LABEL, type Role, type TimeWindow } from "@/lib/domain";
import { formatCount, formatDateTime, formatInt, formatRelative } from "@/lib/format";
import { passwordProblem } from "./logic";
import { ScrollRegion } from "@/components/ui/scroll-region";

const ROLE_LABEL: Record<Role, string> = { viewer: "Viewer", analyst: "Analyst", admin: "Admin" };
const ROLE_HINT: Record<Role, string> = {
  viewer: "Reads everything; changes nothing.",
  analyst: "Also triages alerts and incidents, starts runs, proposes actions and creates reports.",
  admin: "Also approves actions, edits rules, and manages sensors, users and the audit log.",
};

// ---------- Sensors ----------

const SENSOR_STATE: Record<Sensor["state"], { h: Health; label: string }> = {
  online: { h: "operational", label: "Online" },
  offline: { h: "offline", label: "Offline" },
  never_seen: { h: "idle", label: "Never seen" },
};

export function SensorsPanel() {
  const toast = useToast();
  const list = useResource("sensors", (s) => endpoints.sensors(s), { intervalMs: 30_000 });
  const nameId = useFieldId("sensor-name");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  // The key exists only here, in memory, until it is dismissed. It never goes in a URL, a toast or a log.
  const [issued, setIssued] = useState<{ name: string; key: string } | null>(null);
  const [copied, setCopied] = useState(false);
  const [del, setDel] = useState<Sensor | null>(null);

  async function add(e: FormEvent) {
    e.preventDefault();
    const n = name.trim();
    if (!n) return setError("Give the sensor a name.");
    setBusy(true);
    setError(null);
    try {
      const s = await endpoints.createSensor(n);
      setIssued({ name: s.name, key: s.key });
      setCopied(false);
      setName("");
      list.reload();
    } catch (err) {
      setError(toProblem(err).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-5">
      <form onSubmit={add} className="flex flex-wrap items-end gap-2">
        <Field label="New sensor name" htmlFor={nameId} className="w-72 max-w-full" error={error ?? undefined}>
          <Input id={nameId} value={name} maxLength={100} onChange={(e) => setName(e.target.value)} placeholder="edge-gateway-1" />
        </Field>
        <Button type="submit" variant="secondary" loading={busy} icon={<Plus className="size-4" aria-hidden />} className="mb-[1px]">
          Add sensor
        </Button>
      </form>

      {list.status === "loading" ? (
        <SkeletonRows rows={3} />
      ) : list.status === "error" && !list.data ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : !list.data?.items.length ? (
        <EmptyState icon={KeyRound} title="No sensors yet">
          A sensor sends flow and authentication events to /ingest with its own key. Add one above; the key is shown once.
        </EmptyState>
      ) : (
        <ScrollRegion label="Sensors, scrolls sideways" className="overflow-x-auto">
          <DataTable
            caption="Sensors"
            columns={[
              { key: "n", label: "Sensor" },
              { key: "s", label: "State" },
              { key: "l", label: "Last seen" },
              { key: "e", label: "Events, 24 h", align: "right" },
              { key: "c", label: "Added" },
              { key: "x", label: "" },
            ]}
            rows={list.data.items.map((s) => ({
              n: <span className="font-medium text-ink">{s.name}</span>,
              s: <StatusDot state={SENSOR_STATE[s.state].h} label={SENSOR_STATE[s.state].label} />,
              l: s.last_seen_at ? <span title={formatDateTime(s.last_seen_at)}>{formatRelative(s.last_seen_at)}</span> : "never",
              e: <span className="font-mono tabular-nums">{formatInt(s.events_24h)}</span>,
              c: formatDateTime(s.created_at, { seconds: false }),
              x: (
                <Button size="sm" variant="quiet" aria-label={`Delete sensor ${s.name}`} icon={<Trash2 className="size-3.5" aria-hidden />} onClick={() => setDel(s)} />
              ),
            }))}
          />
        </ScrollRegion>
      )}

      <Dialog
        open={issued !== null}
        onClose={() => {
          setIssued(null);
          setCopied(false);
        }}
        title={`Key for ${issued?.name ?? "the sensor"}`}
        description="This is the only time the key is shown. Copy it into the sensor's configuration now; if it is lost, delete the sensor and add a new one."
        footer={
          <Button
            variant="primary"
            onClick={() => {
              setIssued(null);
              setCopied(false);
            }}
          >
            I&apos;ve stored the key
          </Button>
        }
      >
        {issued ? (
          <div className="space-y-2">
            <div className="flex items-start overflow-hidden rounded-md border border-line-strong bg-sunken">
              <code className="min-w-0 flex-1 px-3 py-2.5 font-mono text-[13px] leading-6 text-ink [overflow-wrap:anywhere]" aria-label="Sensor key">
                {issued.key}
              </code>
              <Button
                size="sm"
                variant="quiet"
                className="m-1.5 shrink-0"
                icon={copied ? <Check className="size-3.5" aria-hidden /> : <Copy className="size-3.5" aria-hidden />}
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(issued.key);
                    setCopied(true);
                  } catch {
                    setCopied(false);
                  }
                }}
              >
                {copied ? "Copied" : "Copy key"}
              </Button>
            </div>
            <p className="text-[12.5px] text-ink-3">The sensor sends it as a Bearer token. DECTOVAR stores only a hash of it.</p>
          </div>
        ) : null}
      </Dialog>

      <Dialog
        open={del !== null}
        onClose={() => setDel(null)}
        title={`Delete ${del?.name ?? "this sensor"}?`}
        description="Its key stops working at once. Events it already sent are kept."
        footer={
          <>
            <Button variant="quiet" onClick={() => setDel(null)}>
              Cancel
            </Button>
            <Button
              variant="danger"
              onClick={async () => {
                const s = del;
                setDel(null);
                if (!s) return;
                try {
                  await endpoints.deleteSensor(s.id);
                  toast.push({ tone: "success", title: "Sensor deleted", body: s.name });
                  list.reload();
                } catch (err) {
                  toast.push({ tone: "error", title: "Not deleted", body: toProblem(err).message });
                }
              }}
            >
              Delete sensor
            </Button>
          </>
        }
      />
    </div>
  );
}

// ---------- Users ----------

export function UsersPanel({ meId }: { meId: string | null }) {
  const toast = useToast();
  const list = useResource("users", (s) => endpoints.users({ limit: 200 }, s));
  const [adding, setAdding] = useState(false);
  const [confirm, setConfirm] = useState<{ u: User; patch: { role?: Role; is_active?: boolean }; text: string } | null>(null);

  async function apply(u: User, patch: { role?: Role; is_active?: boolean }) {
    try {
      await endpoints.patchUser(u.id, patch);
      toast.push({
        tone: "success",
        title: "User updated",
        body: patch.is_active === true ? `${u.name} can sign in again.` : `${u.name}. Their sessions were signed out.`,
      });
    } catch (err) {
      toast.push({
        tone: "error",
        title: "Not changed",
        body: isApiError(err) && err.status === 409 ? "That would leave no active admin. Make someone else an admin first." : toProblem(err).message,
      });
    }
    list.reload();
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <p className="max-w-[70ch] text-[13px] leading-6 text-ink-3">
          A role change or deactivation signs the person out everywhere at once. There must always be one active admin.
        </p>
        <Button variant={adding ? "quiet" : "secondary"} size="sm" aria-expanded={adding} icon={adding ? undefined : <Plus className="size-4" aria-hidden />} onClick={() => setAdding((v) => !v)}>
          {adding ? "Close the form" : "Add user"}
        </Button>
      </div>
      {adding ? (
        <AddUser
          onDone={() => {
            setAdding(false);
            list.reload();
          }}
        />
      ) : null}
      {list.status === "loading" ? (
        <SkeletonRows rows={4} />
      ) : list.status === "error" && !list.data ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : (
        <ScrollRegion label="Users, scrolls sideways" className="overflow-x-auto">
          <DataTable
            caption="Users"
            columns={[
              { key: "n", label: "Person" },
              { key: "r", label: "Role" },
              { key: "a", label: "Status" },
              { key: "l", label: "Last sign-in" },
            ]}
            rows={(list.data?.items ?? []).map((u) => ({
              n: (
                <span className="block min-w-[180px]">
                  <span className="text-ink">{u.name}</span>
                  {u.id === meId ? <span className="ml-1.5 text-[12px] text-ink-3">(you)</span> : null}
                  {u.is_demo ? <span className="ml-1.5 text-[12px] text-ink-3">(demo)</span> : null}
                  <span className="block text-[12.5px] text-ink-3">{u.email}</span>
                </span>
              ),
              r: (
                <label>
                  <span className="sr-only">Role for {u.name}</span>
                  <Select
                    value={u.role}
                    className="h-8 w-32 text-[13px]"
                    disabled={u.is_demo}
                    onChange={(e) => {
                      const role = e.target.value as Role;
                      setConfirm({ u, patch: { role }, text: `${u.name} becomes ${ROLE_LABEL[role].toLowerCase()}. ${ROLE_HINT[role]} They are signed out everywhere.` });
                    }}
                  >
                    {ROLES.map((r) => (
                      <option key={r} value={r}>
                        {ROLE_LABEL[r]}
                      </option>
                    ))}
                  </Select>
                </label>
              ),
              a: (
                <span className="flex items-center gap-3 whitespace-nowrap">
                  <StatusDot state={u.is_active ? "operational" : "idle"} label={u.is_active ? "Active" : "Deactivated"} />
                  {u.is_demo ? null : (
                    <Button
                      size="sm"
                      variant="quiet"
                      onClick={() =>
                        setConfirm({
                          u,
                          patch: { is_active: !u.is_active },
                          text: u.is_active ? `${u.name} can no longer sign in, and their sessions end now.` : `${u.name} can sign in again.`,
                        })
                      }
                    >
                      {u.is_active ? "Deactivate" : "Reactivate"}
                      <span className="sr-only"> {u.name}</span>
                    </Button>
                  )}
                </span>
              ),
              l: u.last_login_at ? <span title={formatDateTime(u.last_login_at)}>{formatRelative(u.last_login_at)}</span> : "never",
            }))}
          />
        </ScrollRegion>
      )}
      <Dialog
        open={confirm !== null}
        onClose={() => setConfirm(null)}
        title={confirm?.patch.role ? "Change this person's role?" : confirm?.patch.is_active ? "Reactivate this person?" : "Deactivate this person?"}
        description={confirm?.text}
        footer={
          <>
            <Button variant="quiet" onClick={() => setConfirm(null)}>
              Cancel
            </Button>
            <Button
              variant={confirm?.patch.is_active === false ? "danger" : "primary"}
              onClick={() => {
                const c = confirm;
                setConfirm(null);
                if (c) void apply(c.u, c.patch);
              }}
            >
              {confirm?.patch.role ? "Change role" : confirm?.patch.is_active ? "Reactivate" : "Deactivate"}
            </Button>
          </>
        }
      />
    </div>
  );
}

function AddUser({ onDone }: { onDone: () => void }) {
  const toast = useToast();
  const ids = { e: useFieldId("u-email"), n: useFieldId("u-name"), r: useFieldId("u-role"), p: useFieldId("u-pw") };
  const [f, setF] = useState({ email: "", name: "", role: "analyst" as Role, password: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pwProblem = f.password ? passwordProblem(f.password, f.email) : null;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!f.email.trim() || !f.name.trim()) return setError("Give an email and a name.");
    const p = passwordProblem(f.password, f.email);
    if (p) return setError(p);
    setBusy(true);
    setError(null);
    try {
      const u = await endpoints.createUser({ email: f.email.trim(), name: f.name.trim(), role: f.role, password: f.password });
      toast.push({ tone: "success", title: "User added", body: `${u.name}, ${ROLE_LABEL[u.role].toLowerCase()}. Give them the password in person.` });
      onDone();
    } catch (err) {
      setError(isApiError(err) && err.status === 409 ? "An account with that email already exists." : toProblem(err).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid grid-cols-1 gap-3 rounded-md border border-line-strong bg-raised p-4 sm:grid-cols-2" autoComplete="off">
      <Field label="Email" htmlFor={ids.e}>
        <Input id={ids.e} type="email" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} autoComplete="off" />
      </Field>
      <Field label="Name" htmlFor={ids.n}>
        <Input id={ids.n} value={f.name} maxLength={100} onChange={(e) => setF({ ...f, name: e.target.value })} />
      </Field>
      <Field label="Role" htmlFor={ids.r} hint={ROLE_HINT[f.role]}>
        <Select id={ids.r} value={f.role} onChange={(e) => setF({ ...f, role: e.target.value as Role })}>
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABEL[r]}
            </option>
          ))}
        </Select>
      </Field>
      <Field label="Initial password" htmlFor={ids.p} hint="12 to 128 characters, not the email." error={pwProblem ?? undefined}>
        <Input id={ids.p} type="password" value={f.password} onChange={(e) => setF({ ...f, password: e.target.value })} autoComplete="new-password" />
      </Field>
      {error ? (
        <p role="alert" className="text-[13px] text-[oklch(0.82_0.11_22)] sm:col-span-2">
          {error}
        </p>
      ) : null}
      <div className="sm:col-span-2">
        <Button type="submit" variant="primary" size="sm" loading={busy}>
          Create user
        </Button>
      </div>
    </form>
  );
}

// ---------- Audit log ----------

const PAGE = 50;

function detailValue(v: unknown): string {
  if (v && typeof v === "object" && !Array.isArray(v) && "from" in v && "to" in v) {
    const o = v as { from: unknown; to: unknown };
    return `${detailValue(o.from)} → ${detailValue(o.to)}`;
  }
  if (v === null || v === undefined || v === "") return "none";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

/** Detail as plain text, key: value. Rendered as text, never as HTML. */
export function auditDetail(d: AuditEntry["detail"]): string {
  if (!d || typeof d !== "object") return "";
  return Object.entries(d)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => `${k}: ${detailValue(v)}`)
    .join(" · ");
}

export function AuditPanel() {
  const [win, setWin] = useState<TimeWindow>("7d");
  const [action, setAction] = useState("");
  const [offset, setOffset] = useState(0);
  const [q, setQ] = useState("");
  useEffect(() => {
    const t = setTimeout(() => {
      setQ(action.trim());
      setOffset(0);
    }, 300);
    return () => clearTimeout(t);
  }, [action]);
  const actionId = useFieldId("audit-action");
  const list = useResource(`audit:${win}:${q}:${offset}`, (s) => endpoints.audit({ window: win, action: q || undefined, limit: PAGE, offset }, s));
  const total = list.data?.total ?? 0;
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end gap-3">
        <Segmented
          label="Audit window"
          value={win}
          onChange={(v) => {
            setWin(v);
            setOffset(0);
          }}
          options={WINDOWS.map((w) => ({ value: w, label: w, title: WINDOW_LABEL[w] }))}
        />
        <Field label="Action" htmlFor={actionId} className="w-60">
          <Input
            id={actionId}
            value={action}
            onChange={(e) => setAction(e.target.value)}
            placeholder="rule.update"
            className="h-8 font-mono text-[13px]"
          />
        </Field>
      </div>
      {list.status === "loading" ? (
        <SkeletonRows rows={6} />
      ) : list.status === "error" && !list.data ? (
        <ErrorState error={list.error} onRetry={list.reload} />
      ) : total === 0 ? (
        <p className="text-[13px] text-ink-3">Nothing recorded {q ? `for "${q}" ` : ""}in the last {WINDOW_LABEL[win]}.</p>
      ) : (
        <>
          <p className="text-[12.5px] text-ink-3">{formatCount(total, "entry", "entries")}, newest first.</p>
          <ScrollRegion label="Audit log, scrolls sideways" className="overflow-x-auto">
            <DataTable
              caption="Audit log"
              columns={[
                { key: "t", label: "Time" },
                { key: "w", label: "Who" },
                { key: "a", label: "Action" },
                { key: "g", label: "Target" },
                { key: "d", label: "Detail" },
                { key: "i", label: "IP" },
              ]}
              rows={(list.data?.items ?? []).map((e) => ({
                t: (
                  <span className="whitespace-nowrap" title={formatDateTime(e.ts)}>
                    {formatDateTime(e.ts, { seconds: false })}
                  </span>
                ),
                w: e.actor?.name ?? <span className="text-ink-3">system</span>,
                a: <span className="font-mono text-[12.5px] whitespace-nowrap">{e.action}</span>,
                g: e.target_type ? (
                  <span className="font-mono text-[12px] whitespace-nowrap text-ink-2">
                    {e.target_type}
                    {e.target_id ? ` ${e.target_id.slice(0, 8)}` : ""}
                  </span>
                ) : (
                  "–"
                ),
                d: <span className="block max-w-[420px] text-[12.5px] break-words text-ink-2">{auditDetail(e.detail) || "–"}</span>,
                i: <span className="font-mono text-[12px] text-ink-3">{e.ip ?? "–"}</span>,
              }))}
            />
          </ScrollRegion>
          {total > PAGE ? (
            <div className="flex items-center justify-between gap-3">
              <Button size="sm" variant="quiet" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - PAGE))}>
                Previous page
              </Button>
              <span className="text-[12.5px] text-ink-3">
                {formatInt(offset + 1)}–{formatInt(Math.min(offset + PAGE, total))} of {formatInt(total)}
              </span>
              <Button size="sm" variant="quiet" disabled={offset + PAGE >= total} onClick={() => setOffset(offset + PAGE)}>
                Next page
              </Button>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}
