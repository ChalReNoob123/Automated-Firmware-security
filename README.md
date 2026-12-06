# SentinelForge — Firmware Security Analysis Platform

**Static analysis, SBOM, digital twin emulation, and evidence-backed vulnerability discovery for uploaded IoT firmware — hosted with persistent PostgreSQL and zero-trust MFA/OAuth access control.**

![Status](https://img.shields.io/badge/status-active--development-yellow)
![Stack](https://img.shields.io/badge/stack-TypeScript%20%2B%20Next.js-blue)
![Database](https://img.shields.io/badge/database-PostgreSQL-informational)
![Tests](https://img.shields.io/badge/tests-vitest%20%2B%20Postgres-brightgreen)

## Overview

SentinelForge analyses firmware images that are actually uploaded, and keeps the reasoning behind every verdict reviewable. An image is ingested, hashed and stored per organisation, pushed through acquisition, unpack planning, static analysis and SBOM/VEX generation, and the resulting verdicts are reconciled into a findings queue. Each finding carries the engines that corroborate it, the evidence that produced it, a reproducible emulator snapshot where one exists, and an honest confidence level (`Confirmed`, `Likely`, `Unconfirmed`) instead of a single opaque score.

Whatever cannot be established is reported as not-run rather than invented: discovery, fuzzing, endpoint pentesting, and protocol testing run only when the caller supplies a target, firmware image, or attestation, and real QEMU execution is opt-in.

## Capabilities

- **Zero-trust auth portal (`/login`, `/signup`)** — Standalone login/signup experience with Google & GitHub OAuth 2.0, HMAC single-use OAuth state replay protection, TOTP 2FA enrollment, single-use recovery codes, Enterprise SAML/OIDC SSO (`SSO_IDP_LOGIN_URL`), RBAC across five roles, rotating HttpOnly refresh tokens, and logged device attestation gates.
- **Firmware intake (`/intake`)** — `POST /v1/firmware` accepts raw images (16 MB), deduplicates by SHA-256 per organisation, scans for unpack/compression bombs and debug backdoors, and seals blobs with AES-256-GCM when `FIRMWARE_ENC_KEY` is configured (`encryptedAtRest: false` otherwise).
- **Analysis & Consensus (`/dashboard`, `/reports`, `/findings/[id]`)** — Acquisition, container/unpack planning, static sink and secret scanning, CycloneDX SBOM/VEX generation, root-of-trust evaluation, corroboration consensus, and EPSS/SSVC prioritization.
- **Digital Twin & Device Lab (`/emulator`, `/lab`, `/devices`)** — Asynchronous ELF-derived QEMU digital twin sessions with snapshots and input replay (`EMULATOR_QEMU=1` for hardware binaries), plus practical Android/IoT Device Lab OTA verification, port scanning, diagnostic export, and native USB enumeration.
- **Telemetry, Audit, XR & Copilot (`/telemetry`, `/audit`, `/radar`, `/xr`, `/copilot`)** — Hash-chained tamper-evident SIEM streams (`/v1/ops/siem/live` SSE & `/v1/ops/ws` WebSocket), 24/7 Watchdog self-diagnostics, NVD CVE N-day radar, 3D WebXR/spatial telemetry workspace, and autonomous multi-step Copilot playbooks (`POST /v1/copilot/automate`).

## Repository Layout

| Path | Contents |
|---|---|
| `apps/web` | Next.js App Router console (`:3006` 24/7 / `:3005` dev) — vertical collapsible nav, 4K WebGL/canvas scenes, audio + haptic HUD |
| `apps/api` | Express + WebSocket API (`:4001` 24/7 / `:4000` dev) — auth, OAuth, firmware, pipeline, emulator, findings, graph, radar, patch, SIEM ops |
| `apps/workers` | Analysis engines — acquisition, static, SBOM, RoT, consensus, emulator, fuzz, protocol, N-day, patch verification, binary intel |
| `packages/db` | PostgreSQL schema (`schema.sql`) and migrations (`migrate-002.sql` … `migrate-013.sql`) |
| `packages/graph-service`, `packages/mcp-servers` | Attack-graph service and MCP tool servers |
| `scripts/host-24x7.mjs` | 24/7 supervisor: boots persistent `embedded-postgres` (`.pgdata/postgres`), applies SQL migrations, and supervises API + Web |

## Quick Start (24/7 Supervised Stack + Persistent PostgreSQL)

1. Install dependencies from the repository root (single hoisted `node_modules` tree):

```bash
npm install
npm --prefix apps/workers run build
npm --prefix packages/graph-service run build
npm --prefix packages/mcp-servers run build
npm --prefix apps/api run build
npm --prefix apps/web run build
```

2. Run the 24/7 supervised stack (boots persistent UTF-8 PostgreSQL on `127.0.0.1:5432/sentinelforge`, generates cryptographic `.env` secrets if missing, applies `packages/db` migrations, and monitors API `:4001` + Web `:3006`):

```bash
node scripts/host-24x7.mjs
```

On Windows PowerShell, you can also start/stop in a detached window or use PM2:

```powershell
powershell -ExecutionPolicy Bypass -File host-local.ps1
powershell -ExecutionPolicy Bypass -File host-local.ps1 -Stop
# or via PM2:
pm2 start ecosystem.config.cjs --env production
```

For Google/GitHub OAuth or external Postgres, copy [`.env.example`](./.env.example) values into `.env` (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`, `SF_EXTERNAL_DATABASE_URL`, `FIRMWARE_ENC_KEY`, `EMULATOR_QEMU`).

> **Note:** `apps/web` must resolve React `19.2.3` from the root hoisted `node_modules`; `apps/web/scripts/check-deps.js` blocks builds if a duplicate nested `apps/web/node_modules/react` tree exists.

## Development Mode (Manual Terminals)

```bash
npm --prefix apps/api run dev     # Express API (API_PORT defaults to 4000)
npm --prefix apps/web run dev     # Next.js console (PORT defaults to 3005)
```

## Tests and Continuous Integration

```bash
node apps/web/scripts/check-deps.js
npm --prefix apps/web run test
npm --prefix apps/workers run test
npm --prefix packages/graph-service run test
npm --prefix packages/mcp-servers run test
npm --prefix apps/api run test    # includes real embedded-postgres integration suite
npm run audit:prod
```

`.github/workflows/ci.yml` runs the full workspace build, five TypeScript checks, all workspace test suites, the production dependency audit (`npm audit --workspaces --omit=dev --audit-level=high`), and secret scanning.

## Additional Documentation

- [Security Architecture & Threat Model](./SECURITY.md)
- [Live & Kubernetes Deployment Guide](./DEPLOY_LIVE.md)
- [Database Schema & Migrations](./packages/db/README.md)
- Legacy SentinelGrid prototype archives: [Platform Overview](./ADVANCED_SOC_PLATFORM_README.md), [Implementation Summary](./IMPLEMENTATION_SUMMARY.md), [Quick Start](./QUICK_START_GUIDE.md)
