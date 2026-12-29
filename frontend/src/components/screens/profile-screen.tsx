"use client";

import { useState, type FormEvent } from "react";
import { passwordProblem } from "@/components/settings/logic";
import { Page, PageHeader } from "@/components/shell/page";
import { Button } from "@/components/ui/button";
import { Field, Input, useFieldId } from "@/components/ui/field";
import { Panel, PanelBody, PanelHeader } from "@/components/ui/panel";
import { SkeletonRows } from "@/components/ui/skeleton";
import { useToast } from "@/components/ui/toast";
import { isApiError, toProblem } from "@/lib/api/client";
import { endpoints } from "@/lib/api/endpoints";
import type { User } from "@/lib/api/types";
import { formatDateTime } from "@/lib/format";
import { useSession } from "@/lib/session";

const ROLE_TEXT: Record<User["role"], string> = {
  viewer: "Viewer: you can read everything and change nothing.",
  analyst: "Analyst: you triage alerts and incidents, start runs, propose actions and create reports.",
  admin: "Admin: you also approve actions, edit rules, and manage sensors, users and the audit log.",
};

export function ProfileScreen() {
  const { user } = useSession();
  return (
    <Page className="max-w-[860px]">
      <PageHeader title="User Profile" description="Your account and password." />
      {!user ? (
        <Panel className="p-5">
          <SkeletonRows rows={4} />
        </Panel>
      ) : (
        <div className="space-y-5">
          <Panel aria-labelledby="acct-title">
            <PanelHeader id="acct-title" title="Account" />
            <PanelBody className="space-y-5">
              <dl className="grid grid-cols-1 gap-x-6 gap-y-3 text-[13.5px] sm:grid-cols-2">
                <div>
                  <dt className="text-[12px] text-ink-3">Email</dt>
                  <dd className="mt-0.5 text-ink">{user.email}</dd>
                </div>
                <div>
                  <dt className="text-[12px] text-ink-3">Last sign-in</dt>
                  <dd className="mt-0.5 text-ink">{formatDateTime(user.last_login_at, { seconds: false })}</dd>
                </div>
                <div className="sm:col-span-2">
                  <dt className="text-[12px] text-ink-3">Role</dt>
                  <dd className="mt-0.5 text-ink">{ROLE_TEXT[user.role]}</dd>
                  <dd className="mt-0.5 text-[12.5px] text-ink-3">An admin changes roles in System Settings.</dd>
                </div>
              </dl>
              {user.is_demo ? (
                <p className="rounded-md border border-line bg-sunken px-3.5 py-2.5 text-[13px] text-ink-2">
                  This is the shared demo account, so its name and password can&apos;t be changed.
                </p>
              ) : (
                <NameForm user={user} />
              )}
            </PanelBody>
          </Panel>
          {user.is_demo ? null : (
            <Panel aria-labelledby="pw-title">
              <PanelHeader id="pw-title" title="Change password" description="Changing it signs you out everywhere else; this session stays signed in." />
              <PanelBody>
                <PasswordForm email={user.email} />
              </PanelBody>
            </Panel>
          )}
        </div>
      )}
    </Page>
  );
}

function NameForm({ user }: { user: User }) {
  const { setUser } = useSession();
  const toast = useToast();
  const id = useFieldId("my-name");
  const [name, setName] = useState(user.name);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function save(e: FormEvent) {
    e.preventDefault();
    const n = name.trim();
    if (!n) return setError("Your name can't be empty.");
    if (n === user.name) return setError("That is already your name.");
    setBusy(true);
    setError(null);
    try {
      const u = await endpoints.updateMe(n);
      setUser(u);
      toast.push({ tone: "success", title: "Name saved" });
    } catch (err) {
      setError(toProblem(err).message);
    } finally {
      setBusy(false);
    }
  }
  return (
    <form onSubmit={save} className="flex flex-wrap items-end gap-2">
      <Field label="Name" htmlFor={id} className="w-80 max-w-full" error={error ?? undefined} hint="Shown on notes, approvals and the audit log.">
        <Input id={id} value={name} maxLength={100} onChange={(e) => setName(e.target.value)} autoComplete="name" />
      </Field>
      <Button type="submit" variant="secondary" loading={busy} className="mb-6">
        Save name
      </Button>
    </form>
  );
}

function PasswordForm({ email }: { email: string }) {
  const toast = useToast();
  const ids = { c: useFieldId("pw-current"), n: useFieldId("pw-new"), r: useFieldId("pw-repeat") };
  const [f, setF] = useState({ current: "", next: "", repeat: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const newProblem = f.next ? passwordProblem(f.next, email) : null;
  const mismatch = f.repeat && f.repeat !== f.next ? "The two new passwords differ." : null;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!f.current) return setError("Enter your current password.");
    const p = passwordProblem(f.next, email);
    if (p) return setError(p);
    if (f.next !== f.repeat) return setError("The two new passwords differ.");
    if (f.next === f.current) return setError("The new password is the same as the current one.");
    setBusy(true);
    setError(null);
    try {
      await endpoints.changePassword(f.current, f.next);
      setF({ current: "", next: "", repeat: "" });
      toast.push({ tone: "success", title: "Password changed", body: "Your other sessions were signed out." });
    } catch (err) {
      setError(
        isApiError(err) && err.status === 403 && /current password/i.test(err.message)
          ? "The current password is wrong."
          : isApiError(err) && err.status === 429
            ? "Too many attempts. Wait a few minutes, then try again."
            : toProblem(err).message,
      );
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="grid max-w-md grid-cols-1 gap-3">
      <input type="text" name="username" autoComplete="username" value={email} readOnly hidden />
      <Field label="Current password" htmlFor={ids.c}>
        <Input id={ids.c} type="password" value={f.current} onChange={(e) => setF({ ...f, current: e.target.value })} autoComplete="current-password" />
      </Field>
      <Field label="New password" htmlFor={ids.n} hint="12 to 128 characters, not your email." error={newProblem ?? undefined}>
        <Input id={ids.n} type="password" value={f.next} onChange={(e) => setF({ ...f, next: e.target.value })} autoComplete="new-password" />
      </Field>
      <Field label="Repeat the new password" htmlFor={ids.r} error={mismatch ?? undefined}>
        <Input id={ids.r} type="password" value={f.repeat} onChange={(e) => setF({ ...f, repeat: e.target.value })} autoComplete="new-password" />
      </Field>
      {error ? (
        <p role="alert" className="text-[13px] text-[oklch(0.82_0.11_22)]">
          {error}
        </p>
      ) : null}
      <div>
        <Button type="submit" variant="primary" loading={busy}>
          Change password
        </Button>
      </div>
    </form>
  );
}
