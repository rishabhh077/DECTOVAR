"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { motion } from "motion/react";
import { ArrowRight, FlaskConical, Lock } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { Wordmark } from "@/components/brand/logo";
import { Button } from "@/components/ui/button";
import { Exhibit } from "@/components/ui/exhibit";
import { Field, Input } from "@/components/ui/field";
import { api, isApiError } from "@/lib/api/client";
import type { PublicConfig, User } from "@/lib/api/types";
import { safeReturnPath } from "@/lib/session";

type ConfigState = { status: "loading" } | { status: "ok"; config: PublicConfig } | { status: "unreachable" };

function messageFor(e: unknown): string {
  if (!isApiError(e)) return "Sign-in failed. Try again.";
  if (e.status === 0) return "The DECTOVAR API can't be reached. Check that the backend is running, then try again.";
  if (e.status === 429) {
    const mins = e.retryAfter ? Math.max(1, Math.ceil(e.retryAfter / 60)) : null;
    return mins ? `Too many attempts. Try again in ${mins} min.` : "Too many attempts. Wait a few minutes, then try again.";
  }
  if (e.status === 401 || e.status === 400 || e.status === 422) return "That email and password don't match an active account.";
  if (e.status === 404) return "The demo account is turned off on this server.";
  return e.message || "Sign-in failed. Try again.";
}

export function LoginScreen() {
  const router = useRouter();
  const params = useSearchParams();
  const next = safeReturnPath(params.get("next"));
  const [config, setConfig] = useState<ConfigState>({ status: "loading" });
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<"login" | "demo" | null>(null);

  useEffect(() => {
    const ctl = new AbortController();
    api
      .get<PublicConfig>("/config", undefined, ctl.signal)
      .then((c) => setConfig({ status: "ok", config: c }))
      .catch((e: unknown) => {
        if ((e as Error)?.name !== "AbortError") setConfig({ status: "unreachable" });
      });
    return () => ctl.abort();
  }, []);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (!email.trim() || !password) {
      setError("Enter your email and password.");
      return;
    }
    setBusy("login");
    try {
      await api.post<{ user: User }>("/auth/login", { email: email.trim(), password });
      router.replace(next);
    } catch (err) {
      setError(messageFor(err));
      setBusy(null);
    }
  }

  async function onDemo() {
    setError(null);
    setBusy("demo");
    try {
      await api.post<{ user: User }>("/auth/demo");
      router.replace(next);
    } catch (err) {
      setError(messageFor(err));
      setBusy(null);
    }
  }

  const demo = config.status === "ok" && config.config.demo_mode;

  return (
    <div className="grid min-h-dvh lg:grid-cols-[minmax(440px,1fr)_1.15fr]">
      <main id="main" className="relative flex flex-col px-6 py-8 sm:px-12 lg:px-16">
        <Link href="/" className="flex items-center self-start rounded-sm" aria-label="DECTOVAR home">
          <Wordmark />
        </Link>

        <motion.div
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ duration: 0.4, ease: [0.16, 1, 0.3, 1] }}
          className="my-auto w-full max-w-[400px] py-12"
        >
          <h1 className="font-display text-[30px] leading-9 font-semibold tracking-[-0.02em]">Sign in</h1>
          <p className="mt-2 text-[14.5px] leading-6 text-ink-2">
            Accounts are created by an administrator. There is no public sign-up.
          </p>

          <form className="mt-8 flex flex-col gap-4" onSubmit={onSubmit} noValidate>
            <Field label="Email" htmlFor="email">
              <Input
                id="email"
                name="email"
                type="email"
                autoComplete="username"
                inputMode="email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "login-error" : undefined}
                required
              />
            </Field>
            <Field label="Password" htmlFor="password">
              <Input
                id="password"
                name="password"
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? "login-error" : undefined}
                required
              />
            </Field>

            {error ? (
              <p id="login-error" role="alert" className="rounded-md border border-[oklch(0.66_0.215_22/0.35)] bg-[oklch(0.66_0.215_22/0.08)] px-3 py-2.5 text-[13.5px] leading-5 text-[oklch(0.88_0.07_22)]">
                {error}
              </p>
            ) : null}

            <Button type="submit" variant="primary" size="lg" loading={busy === "login"} disabled={busy !== null} className="mt-1 w-full">
              Sign in
            </Button>
          </form>

          {demo ? (
            <div className="mt-8 border-t border-line pt-6">
              <p className="text-[13.5px] leading-5 text-ink-2">
                Evaluating DECTOVAR? The demo analyst account can start simulation scenarios. Everything they produce is
                stamped as simulated.
              </p>
              <Button
                variant="secondary"
                size="lg"
                className="mt-3 w-full"
                onClick={onDemo}
                loading={busy === "demo"}
                disabled={busy !== null}
                icon={<FlaskConical className="size-4 text-origin" aria-hidden />}
              >
                Open the interactive demo
              </Button>
            </div>
          ) : config.status === "unreachable" ? (
            <p className="mt-8 border-t border-line pt-6 text-[13px] leading-5 text-ink-3">
              The API isn&apos;t answering, so sign-in and the demo are unavailable right now.
            </p>
          ) : null}
        </motion.div>

        <p className="text-[12px] text-ink-3">
          {config.status === "ok" ? `Server ${config.config.version}` : "\u00a0"}
        </p>
      </main>

      <aside aria-hidden className="relative hidden overflow-hidden border-l border-line bg-sunken lg:block">
        <div className="dv-grid dv-grid-fade absolute inset-0" />
        <div className="dv-ruler-x absolute inset-x-0 top-0 h-3 opacity-70" />
        <div className="dv-ruler-y absolute inset-y-0 left-0 w-3 opacity-70" />
        <div className="relative flex h-full flex-col justify-end p-14">
          <div className="max-w-[460px]">
            <Exhibit mark="EVIDENCE" source="kept with every alert" />
            <p className="mt-5 font-display text-[28px] leading-[1.2] font-semibold tracking-[-0.02em] text-ink">
              Every alert shows what was observed, the threshold it crossed, and the events behind it.
            </p>
            <ul className="mt-8 space-y-3 text-[14px] leading-6 text-ink-2">
              <li className="flex gap-3">
                <Lock className="mt-1 size-4 shrink-0 text-emerald" />
                Sessions use httpOnly cookies and end everywhere when your password or role changes.
              </li>
              <li className="flex gap-3">
                <FlaskConical className="mt-1 size-4 shrink-0 text-origin" />
                Simulated and replayed traffic is stamped on every row, chart and report.
              </li>
              <li className="flex gap-3">
                <ArrowRight className="mt-1 size-4 shrink-0 text-cyan" />
                Response actions are approved here and carried out by a person. DECTOVAR executes nothing.
              </li>
            </ul>
          </div>
        </div>
      </aside>
    </div>
  );
}
