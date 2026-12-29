import { NextResponse, type NextRequest } from "next/server";

/**
 * Per-request Content-Security-Policy with a script nonce. Next reads the nonce from
 * the request's CSP header and stamps it onto its own scripts.
 *
 * style-src keeps 'unsafe-inline' because React, Recharts and React Flow write inline
 * style attributes during SSR; scripts, which are the injection risk, stay nonce-only.
 */
/** Headers a client could use to claim another address. The API throttles logins by client IP. */
const FORWARDING_HEADERS = ["x-forwarded-for", "x-real-ip", "forwarded", "x-forwarded-proto", "x-forwarded-port"];

/**
 * /api/* is forwarded to FastAPI here, at request time, so the API origin can change
 * without a rebuild (next.config rewrites are fixed at build).
 *
 * Next forwards a client's own X-Forwarded-For verbatim and adds none of its own, and the
 * API trusts loopback as a proxy, so a client could pick its throttling address. Unless
 * DECTOVAR_TRUST_FORWARDED=1 (a real reverse proxy in front sets these headers), they are
 * removed: the API then sees this server's address for every browser.
 */
function forwardApi(request: NextRequest): NextResponse {
  const origin = process.env.DECTOVAR_API_ORIGIN ?? "http://127.0.0.1:8000";
  const target = new URL(request.nextUrl.pathname + request.nextUrl.search, origin);
  const headers = new Headers(request.headers);
  if (process.env.DECTOVAR_TRUST_FORWARDED !== "1") {
    for (const h of FORWARDING_HEADERS) headers.delete(h);
  }
  return NextResponse.rewrite(target, { request: { headers } });
}

export function proxy(request: NextRequest) {
  if (request.nextUrl.pathname.startsWith("/api/")) return forwardApi(request);

  const nonce = btoa(crypto.randomUUID());
  const isDev = process.env.NODE_ENV === "development";
  const ws = process.env.NEXT_PUBLIC_WS_URL ?? "ws://127.0.0.1:8000/api/v1/ws";
  let wsOrigin = "";
  try {
    const u = new URL(ws);
    wsOrigin = `${u.protocol}//${u.host}`;
  } catch {
    wsOrigin = "";
  }

  const csp = [
    "default-src 'self'",
    `script-src 'self' 'nonce-${nonce}' 'strict-dynamic'${isDev ? " 'unsafe-eval'" : ""}`,
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' blob: data:",
    "font-src 'self'",
    `connect-src 'self' ${wsOrigin}${isDev ? " ws://localhost:* ws://127.0.0.1:*" : ""}`.trim(),
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "worker-src 'self' blob:",
    // Only over https; on plain-http local serving it would break every subresource.
    ...(request.nextUrl.protocol === "https:" || request.headers.get("x-forwarded-proto") === "https" ? ["upgrade-insecure-requests"] : []),
  ].join("; ");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    "/api/:path*",
    {
      source: "/((?!api/|_next/static|_next/image|favicon.ico|icon.svg).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
