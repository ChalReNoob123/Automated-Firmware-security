# SentinelForge Deployment Guide

This guide covers local 24/7 operation, production deployment (Vercel or
Kubernetes), configuration, migrations, and post-deploy verification.

## 1. Prerequisites

- Node.js `>=20` and npm (workspaces are hoisted from the repo root).
- PostgreSQL 16+ for persistent production state (embedded PostgreSQL is used
  by the local supervisor; managed Postgres for production).
- Optional: `qemu-system-*` binary when `EMULATOR_QEMU=1`.
- Optional: OAuth provider credentials, NVD API key, LLM endpoint.

Build/test commands are run from the repository root:

```bash
npm install
npm run check:deps
npm run build:workspaces
```

`check:deps` verifies a single hoisted React/Next tree before builds.

## 2. Configuration

Root `.env` is loaded by API scripts and `scripts/host-24x7.mjs`; the web app is
configured by `NEXT_PUBLIC_*` variables at build time and server env at runtime.
Start from [`.env.example`](../.env.example).

### Core

| Variable | Default | Purpose |
|---|---|---|
| `API_PORT` | `4001` (supervisor) / `4000` (dev) | API listen port |
| `WEB_PORT` | `3006` (supervisor) / `3005` (dev) | Web listen port |
| `DATABASE_URL` | unset (memory; **not production**) | PostgreSQL connection string; local hosts skip forced TLS, remote hosts use TLS |
| `SF_EXTERNAL_DATABASE_URL` | unset | Lets `host-24x7.mjs` use an external managed Postgres instead of embedded `.pgdata` |
| `JWT_SECRET` | dev fallback (must override) | Access-token signing secret |
| `JWT_REFRESH_SECRET` | dev fallback (must override) | Refresh-token signing + cookie-seal key derivation |
| `PUBLIC_API_URL` | — | Public API base used in callbacks/manifests |
| `INTERNAL_API_URL` | — | Upstream used by the Next.js reverse proxy |
| `NEXT_PUBLIC_API_URL` | `http://localhost:4000` | Browser-visible API origin; also proxy fallback |
| `PUBLIC_WEB_URL` / `WEB_BASE_URL` | — | Web origin used in links/callbacks |
| `ALLOWED_ORIGINS` | localhost dev origins | Comma-separated CORS/WS/proxy origin allowlist. Must include the web origin in production. |
| `COOKIE_SECURE` | auto in HTTPS env | Force `Secure` on refresh cookie |
| `ALLOW_DEMO_ROUTES` | unset | Set `1` only to re-enable demo routes/profile in production; never set for production |
| `FIRMWARE_ENC_KEY` | unset | 32-byte key (hex or base64) for AES-256-GCM firmware-at-rest sealing; when unset, API reports `encryptedAtRest: false` honestly |
| `PG_POOL_MAX` | library default | Postgres pool size |

### Security / Auth

| Variable | Purpose |
|---|---|
| `AUTH_RATE_LIMIT` / `SESSION_RATE_LIMIT` | Override auth/session rate budgets (production defaults 60/15 min and 360/15 min) |
| `SIEM_CHAIN_SECRET` | HMAC key material for audit/SIEM hash chain (`SECURITY.md`) |
| `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET` | Google OAuth |
| `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET` | GitHub OAuth |
| `SSO_IDP_LOGIN_URL`, `SSO_ENTITY_ID`, `SSO_CALLBACK_URL`, `SSO_SHARED_SECRET`, `SSO_STATE_SECRET` | Enterprise SAML/OIDC hook |
| `AUDIT_WEBHOOK`, `SIEM_WEBHOOK_URL`, `DEV_ALERT_WEBHOOK`, `INVITE_WEBHOOK_URL` | Optional outbound notifications |

### Optional Features

| Variable | Purpose |
|---|---|
| `EMULATOR_QEMU`, `EMULATOR_QEMU_BIN`, `EMULATOR_QEMU_TIMEOUT_MS` | Enable and bound QEMU twin execution |
| `NVD_API_KEY` | Higher NVD rate limits for live CVE verification |
| `EPSS_LIVE` | Allow live EPSS lookups |
| `LLM_API_URL`, `LLM_API_KEY`, `LLM_MODEL` | Copilot LLM backend |
| `NEO4J_HTTP_URL`, `NEO4J_USER`, `NEO4J_PASSWORD`, `NEO4J_DATABASE` | Optional Neo4j export/integration |
| `SELF_SCAN_INTERVAL_MS`, `WATCHDOG_INTERVAL_MS` | Background loop intervals |
| `NATIVE_UNPACK`, `BENCH_N` | Opt-in native unpack; benchmark size |

## 3. Local 24/7 Stack

```bash
node scripts/host-24x7.mjs            # boots embedded Postgres + API + Next
node scripts/host-24x7.mjs --rebuild  # force rebuild + restart
node scripts/host-24x7.mjs --no-build # reuse existing build
```

What it does:
- Ensures secrets and `.env` defaults (generates random JWT secrets/password if
  missing), starts persistent PostgreSQL in `.pgdata/postgres` (or uses
  `SF_EXTERNAL_DATABASE_URL`), applies schema/migrations.
- Builds workspaces unless `--no-build`, starts API on `API_PORT` (`4001`) and
  Next on `WEB_PORT` (`3006`), logs to `logs/host-24x7.log`.

Development mode:

```bash
npm --prefix apps/api run dev   # tsx watch, :4000
npm --prefix apps/web run dev   # next dev, :3005
```

## 4. Database Migrations

- Schema: [`packages/db/schema.sql`](../packages/db/schema.sql)
- Idempotent migrations: `packages/db/migrate-002.sql` through
  `migrate-014.sql`, applied in numeric order.
- Automatic: `apps/api/src/migrate.ts` (`ensureSchemaReady`) runs on API boot /
  Vercel cold start and host supervisor; `apps/api/api/index.mjs` returns `503`
  while warming if initialization fails.
- Explicit/manual: after `npm run build:workspaces`, run
  `node apps/api/scripts/migrate-prod.mjs` with `DATABASE_URL` set.
- Migrations include tenant-isolation columns (`org_id`), dedupe/sequence
  reconciliation for findings, refresh/cookie hardening tables, encrypted blob
  flag correction, and SIEM hash-chain table with FK removal (014) so deleting
  users/orgs cannot invalidate historical chain links.

## 5. Production Option A — Vercel (Web) + Vercel (API)

Two projects from the same repo (see `vercel.json`, `vercel.api.json`):

1. **API project** (`vercel.api.json`, root `apps/api` config): build runs
   `scripts/build-vercel.mjs` (builds workers/graph/mcp, API, copies output to
   `public/`, runs `migrate-prod.mjs`), functions entry `api/index.mjs`,
   rewrites `/(.*)` → `/api/index`. Set `DATABASE_URL` and secrets in Vercel
   env (see below).
2. **Web project** (`vercel.json`): framework Next.js, build command
   `node apps/web/scripts/check-deps.js && npm --prefix apps/web run build`,
   output `apps/web/.next`. Set `NEXT_PUBLIC_API_URL=https://<api-domain>`
   (build-time) and `INTERNAL_API_URL=https://<api-domain>`.

```bash
npm run build:workspaces
npx vercel deploy --prod -A vercel.api.json --project sentinelforge-api --yes
npx vercel deploy --prod --project sentinelforge --yes
```

Required API env in production:
`DATABASE_URL`, `JWT_SECRET` (32+ random bytes), `JWT_REFRESH_SECRET`,
`ALLOWED_ORIGINS=https://<web-domain>`, `PUBLIC_API_URL`, `PUBLIC_WEB_URL`,
`COOKIE_SECURE=1`, strongly recommended `FIRMWARE_ENC_KEY` and
`SIEM_CHAIN_SECRET`. Do **not** set `ALLOW_DEMO_ROUTES`.

Notes:
- Serverless functions are request-scoped; the WebSocket hub (`/v1/ops/ws`)
  and background loops are limited there. Use Option B when persistent
  WebSockets/background loops are required.
- The Next.js proxy resolves upstream in order `INTERNAL_API_URL` →
  `NEXT_PUBLIC_API_URL` → production fallback
  `https://sentinelforge-api.vercel.app` (or `http://127.0.0.1:4001` outside
  production). Set `INTERNAL_API_URL`/`NEXT_PUBLIC_API_URL` to override; the
  hardcoded fallback is intentional for the default Vercel project and should
  be reviewed if you fork/host elsewhere.
- OAuth callback URLs to register with providers:
  `https://<api-domain>/v1/auth/oauth/google/callback`,
  `.../github/callback`.

## 6. Production Option B — Kubernetes / Containers

Manifests live in [`k8s/`](../k8s):
`namespace.yaml`, `configmap.yaml`, `postgres.yaml`, `api.yaml`, `web.yaml`,
`workers.yaml`, `ingress.yaml`, `network-policy.yaml`, `kustomization.yaml`.

1. Build images that run `npm run build:workspaces`; API runs
   `node apps/api/dist/index.js` (long-lived process for WS + loops), web runs
   `npm --prefix apps/web run start` (or `next start -p <port>`).
2. Create secrets for `DATABASE_URL`, `JWT_SECRET`, `JWT_REFRESH_SECRET`,
   `FIRMWARE_ENC_KEY`, `SIEM_CHAIN_SECRET`; patch the configmap with the real
   `ALLOWED_ORIGINS`, `PUBLIC_API_URL`, `PUBLIC_WEB_URL`.
3. Apply `kubectl apply -k k8s/` (adjust images, storage class, ingress host
   and TLS issuer first).
4. Network policy restricts traffic between ingress/web/api/Postgres.
5. Probes should use `GET /health` (liveness) and `GET /ready` (readiness).

## 7. Post-Deploy Verification Checklist

| Check | Command / Request | Expected |
|---|---|---|
| Liveness | `curl -f https://<api>/health` | `200 {"ok":true}` |
| Readiness | `curl -f https://<api>/ready` | `200 {"ready":true,"persistence":"postgres"}` |
| Security headers (web) | `curl -I https://<web>/` | CSP, HSTS, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy` |
| Demo gating | `curl -o /dev/null -w '%{http_code}' https://<api>/v1/graph/demo` | `404` in production |
| WebSocket | connect `/v1/ops/ws?token=<access>` from allowed origin | `ready` frame |
| Firmware encryption | upload firmware, check response `encryptedAtRest` | `true` when `FIRMWARE_ENC_KEY` set; honest `false` otherwise |
| Immutable assets | fetch a `/_next/static/*` asset | `Cache-Control: public, max-age=31536000, immutable` |
| Audit chain | `GET /v1/ops/audit/verify` | chain valid |

## 8. Backup, Upgrades, Rollback

- Back up managed PostgreSQL (PITR/snapshots) including `firmware_blobs` and
  `siem_events`. Rotation of `SIEM_CHAIN_SECRET` invalidates chain verification
  of older entries; treat it as a long-lived secret.
- Upgrades: `npm install && npm run typecheck && npm run build:workspaces &&
  npm run test:workspaces && npm run test:e2e`; apply migrations via boot or
  `migrate-prod.mjs`. Migrations are idempotent and additive; confirm with a
  staging restore first.
- Rollback: redeploy the previous Vercel deployment/image. Migrations are
  forward-only/additive; do not downgrade a database by dropping columns that
  older/newer code may still read.
- If `FIRMWARE_ENC_KEY` is changed, previously sealed blobs require the old key
  to be recoverable; rotate via re-encryption workflow or retain old key.

## 9. Local Verification Commands

```bash
npm run typecheck
npm run build:workspaces
npm run test:workspaces
npm run test:e2e          # after build; boots built API + Next on ephemeral ports
npm run audit:prod
```

See [`TESTING.md`](./TESTING.md) for the full test inventory.
