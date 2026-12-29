import type { NextConfig } from "next";

// Browser calls go to /api/* on this origin and src/proxy.ts forwards them to FastAPI,
// so the httpOnly auth cookies stay first-party (docs/DECISIONS.md #3).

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
  // A second copy (QA on 3001) can build into its own directory: NEXT_DIST_DIR=.next-qa.
  distDir: process.env.NEXT_DIST_DIR ?? ".next",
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
  async headers() {
    return [{ source: "/:path*", headers: securityHeaders }];
  },
};

export default nextConfig;
