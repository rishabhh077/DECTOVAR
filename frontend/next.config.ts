import type { NextConfig } from "next";

// Browser calls go to /api/* on this origin; Next forwards them to FastAPI so the
// httpOnly auth cookies stay first-party (docs/DECISIONS.md #3).
const API_ORIGIN = process.env.DECTOVAR_API_ORIGIN ?? "http://127.0.0.1:8000";

// Headers that do not depend on the request. The Content-Security-Policy carries a
// per-request nonce, so it is set in src/proxy.ts instead.
const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()",
  },
];

const nextConfig: NextConfig = {
  poweredByHeader: false,
  // Docker images want a self-contained server; native `npm run start` does not.
  ...(process.env.BUILD_STANDALONE === "1" ? { output: "standalone" as const } : {}),
  reactStrictMode: true,
  // Every page is rendered per request so it can carry the CSP nonce; see src/proxy.ts.
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  async rewrites() {
    return [{ source: "/api/:path*", destination: `${API_ORIGIN}/api/:path*` }];
  },
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
