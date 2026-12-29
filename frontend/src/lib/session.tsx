"use client";

import { usePathname, useRouter } from "next/navigation";
import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from "react";
import { api, isApiError, onSessionEnded } from "@/lib/api/client";
import type { User } from "@/lib/api/types";

type SessionState =
  | { status: "loading"; user: null }
  | { status: "signed-in"; user: User }
  | { status: "error"; user: null; message: string };

interface SessionApi {
  state: SessionState;
  user: User | null;
  setUser: (u: User) => void;
  signOut: () => Promise<void>;
  /** The session ended elsewhere: go to sign-in and come back here afterwards. */
  sessionEnded: () => void;
  reload: () => void;
}

const Ctx = createContext<SessionApi | null>(null);

export function useSession(): SessionApi {
  const v = useContext(Ctx);
  if (!v) throw new Error("useSession outside SessionProvider");
  return v;
}

export function loginHref(returnTo: string | null): string {
  if (!returnTo || returnTo === "/" || !returnTo.startsWith("/") || returnTo.startsWith("//")) return "/login";
  return `/login?next=${encodeURIComponent(returnTo)}`;
}

/** A return path from ?next= is only honoured when it is a same-origin path. */
export function safeReturnPath(next: string | null | undefined, fallback = "/command"): string {
  if (!next || !next.startsWith("/") || next.startsWith("//") || next.startsWith("/\\") || next.startsWith("/login")) return fallback;
  return next;
}

/**
 * Loads the signed-in user, and sends the browser to /login (keeping the return path) when
 * the session is missing or ends: logout elsewhere, a password or role change, or a 4401
 * from the socket (the socket layer calls `signedOut`).
 */
export function SessionProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const pathname = usePathname();
  const [state, setState] = useState<SessionState>({ status: "loading", user: null });
  const [nonce, setNonce] = useState(0);

  const toLogin = useCallback(() => {
    const ret = typeof window !== "undefined" ? window.location.pathname + window.location.search : pathname;
    router.replace(loginHref(ret));
  }, [router, pathname]);

  useEffect(() => {
    let alive = true;
    const ctl = new AbortController();
    api
      .get<User>("/auth/me", undefined, ctl.signal)
      .then((u) => {
        if (alive) setState({ status: "signed-in", user: u });
      })
      .catch((e: unknown) => {
        if (!alive || (e as Error)?.name === "AbortError") return;
        if (isApiError(e) && e.status === 401) {
          toLogin();
          return;
        }
        setState({
          status: "error",
          user: null,
          message: isApiError(e) && e.status === 0 ? "The DECTOVAR API can't be reached." : "Your session couldn't be loaded.",
        });
      });
    return () => {
      alive = false;
      ctl.abort();
    };
    // Re-run only on an explicit reload.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nonce]);

  useEffect(() => onSessionEnded(toLogin), [toLogin]);

  const signOut = useCallback(async () => {
    try {
      await api.post("/auth/logout");
    } catch {
      // The session may already be gone; leaving is still correct.
    }
    router.replace("/login");
  }, [router]);

  const value = useMemo<SessionApi>(
    () => ({
      state,
      user: state.status === "signed-in" ? state.user : null,
      setUser: (u) => setState({ status: "signed-in", user: u }),
      signOut,
      sessionEnded: toLogin,
      reload: () => setNonce((n) => n + 1),
    }),
    [state, signOut, toLogin],
  );

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}
