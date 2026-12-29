#!/usr/bin/env node
/**
 * Build the browser demo into /demo: a copy of frontend/ with web-demo/overlay on top, exported as static files.
 * frontend/ itself is only read. Usage: node web-demo/build.mjs   (needs `npm ci` in frontend/ once)
 */
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const root = dirname(here);
const work = join(here, ".build");
const BASE = process.env.DEMO_BASE_PATH ?? "/DECTOVAR/demo";

mkdirSync(work, { recursive: true });
for (const name of readdirSync(work)) if (name !== "node_modules") rmSync(join(work, name), { recursive: true, force: true });
const skip = new Set(["node_modules", ".screens", "coverage", "tsconfig.tsbuildinfo", "public"]);
for (const name of readdirSync(join(root, "frontend"))) {
  if (skip.has(name) || name.startsWith(".next") || name.startsWith(".env")) continue;
  cpSync(join(root, "frontend", name), join(work, name), { recursive: true });
}
if (!existsSync(join(work, "node_modules"))) {
  // A real copy, because Turbopack does not follow links out of the project. On macOS -c shares the disk blocks.
  const from = join(root, "frontend", "node_modules");
  execFileSync("cp", [process.platform === "darwin" ? "-cR" : "-R", from, work], { stdio: "inherit" });
}
cpSync(join(here, "overlay"), work, { recursive: true });

/** Change one place in a copied file, and stop if the original no longer has it. */
function patch(file, from, to) {
  const path = join(work, file);
  const text = readFileSync(path, "utf8");
  if (text.split(from).length !== 2) throw new Error(`${file}: expected exactly one "${from}"`);
  writeFileSync(path, text.replace(from, () => to));
}

// No server: no per-request headers. The policy moves into the page, and still allows no other host.
rmSync(join(work, "src/proxy.ts"));
const csp =
  "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' blob: data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'";
patch("src/app/layout.tsx", 'import { headers } from "next/headers";\n', "");
patch("src/app/layout.tsx", "export default async function", "export default function");
patch("src/app/layout.tsx", "  await headers();\n", "");
patch("src/app/layout.tsx", '      <body className="bg-ground', `      <head>\n        <meta httpEquiv="Content-Security-Policy" content="${csp}" />\n      </head>\n      <body className="bg-ground`);
patch("src/app/layout.tsx", 'default: "DECTOVAR", template: "%s · DECTOVAR"', 'default: "DECTOVAR recorded demo", template: "%s · DECTOVAR recorded demo"');
patch("src/components/providers.tsx", '"use client";\n', '"use client";\n\nimport "@/demo/install";\n');
for (const kind of ["alerts", "incidents", "reports"]) {
  patch(
    `src/app/(app)/${kind}/[id]/page.tsx`,
    "export default async function",
    `export const dynamicParams = false;\nexport function generateStaticParams() {\n  return ids.${kind}.map((id) => ({ id }));\n}\n\nexport default async function`,
  );
  patch(`src/app/(app)/${kind}/[id]/page.tsx`, 'import type { Metadata } from "next";\n', 'import type { Metadata } from "next";\nimport ids from "@/demo/ids.json";\n');
}
patch("next.config.ts", "  reactStrictMode: true,\n", `  reactStrictMode: true,\n  output: "export",\n  basePath: "${BASE}",\n  trailingSlash: true,\n`);
patch("next.config.ts", '  async headers() {\n    return [{ source: "/:path*", headers: securityHeaders }];\n  },\n', "");
patch("next.config.ts", 'import type { NextConfig } from "next";\n', 'import type { NextConfig } from "next";\n\n/* eslint-disable @typescript-eslint/no-unused-vars */\n');

const run = (...args) => execFileSync("npx", args, { cwd: work, stdio: "inherit", env: { ...process.env, NEXT_PUBLIC_BASE_PATH: BASE, NEXT_TELEMETRY_DISABLED: "1" } });
if (!process.argv.includes("--no-build")) {
  run("next", "build");
  rmSync(join(root, "demo"), { recursive: true, force: true });
  cpSync(join(work, "out"), join(root, "demo"), { recursive: true });
  console.log(`demo/ built for ${BASE}/`);
}
