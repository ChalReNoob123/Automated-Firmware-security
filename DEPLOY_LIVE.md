# SentinelForge — Live Deployment (Vercel + PostgreSQL)

Architecture for production hosting:

| Piece | Host | Config |
|---|---|---|
| Web UI (`apps/web`) | **Vercel** | Global CDN + Next.js App Router (`vercel.json`) |
| API (`apps/api`) | **Vercel Serverless** or Container/VM | `vercel.api.json` + `apps/api/api/index.mjs` (or Docker / Node for WebSockets) |
| Postgres | **Neon / Supabase / Managed Postgres** | `DATABASE_URL` + idempotent migrations (`apps/api/scripts/migrate-prod.mjs`, `apps/api/src/migrate.ts`) |

## 1. PostgreSQL Database Setup

1. Provision Neon or Supabase PostgreSQL 16+.
2. Migrations in `packages/db/schema.sql` and `packages/db/migrate-002.sql`..`migrate-013.sql` are idempotent and automatically applied on cold start / `node apps/api/scripts/migrate-prod.mjs`.

## 2. Backend API (`sentinelforge-api`)

1. Set environment variables in Vercel (or container runtime):
   - `DATABASE_URL=<postgres-uri>`
   - `JWT_SECRET` & `JWT_REFRESH_SECRET` (random 32+ byte secrets)
   - `PUBLIC_API_URL=https://<your-api-domain>`
   - `PUBLIC_WEB_URL=https://<your-web-domain>`
   - `ALLOWED_ORIGINS=https://<your-web-domain>`
   - `COOKIE_SECURE=1`
   - Optional OAuth: `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `FIRMWARE_ENC_KEY`
2. Build workspaces & deploy:

```bash
npm run build:workspaces
npx vercel deploy --prod -A vercel.api.json --project sentinelforge-api --yes
```

3. Verify `GET https://<your-api-domain>/health` returns HTTP `200` and `/ready` reports `"persistence":"postgres"`.

## 3. Web UI (`sentinelforge`)

1. Set build-time **Environment Variables** in Vercel:
   - `NEXT_PUBLIC_API_URL=https://<your-api-domain>`
2. Deploy from monorepo root (`vercel.json`):

```bash
npx vercel deploy --prod --project sentinelforge --yes
```

3. Add your `https://<your-web-domain>` origin to:
   - `ALLOWED_ORIGINS` and `PUBLIC_WEB_URL` on `sentinelforge-api`
   - **Authorized JavaScript origins** in Google Cloud Console (`GOOGLE_CLIENT_ID`)
   - Your GitHub OAuth App **Authorization callback URL** (`https://<your-api-domain>/v1/auth/oauth/github/callback`)
