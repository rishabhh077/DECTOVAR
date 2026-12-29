# DECTOVAR web

Next.js 16 (App Router), TypeScript strict, Tailwind CSS 4, Motion, Recharts, React Flow. No Docker needed.

```sh
cp .env.example .env.local   # optional; defaults point at 127.0.0.1:8000
npm ci
npm run dev                  # http://127.0.0.1:3000  (PORT=3001 npm run dev for a second copy)
npm run build && npm run start
npm run lint
npm run typecheck            # next typegen + tsc
npm test                     # Vitest unit tests
npm run gen:api              # regenerate src/lib/api/schema.d.ts from the running API's OpenAPI
```

| Variable | Default | Used by |
|---|---|---|
| `DECTOVAR_API_ORIGIN` | `http://127.0.0.1:8000` | Next server: `/api/*` is rewritten here, so auth cookies stay same-origin |
| `NEXT_PUBLIC_WS_URL` | `ws://127.0.0.1:8000/api/v1/ws` | Browser: the live WebSocket (inlined at build time) |
| `PORT` | `3000` | `next dev` / `next start` |
| `BUILD_STANDALONE` | unset | `1` makes `next build` emit `.next/standalone` for container images |

Security headers are set in `next.config.ts`; the Content-Security-Policy, with a per-request script nonce, is set in
`src/proxy.ts`. Every page renders per request so the nonce can be applied.

Layout: `src/app` routes, `src/components/ui` the DECTOVAR component kit, `src/components/shell` the app frame,
`src/lib/api` the HTTP client and generated types, `src/lib/ws` the WebSocket client with `seq` resync.
Design rules live in `../DESIGN.md`; product facts in `../PRODUCT.md`.
