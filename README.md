# SentinelForge — Automated IoT & Firmware Security Platform

**Evidence-backed firmware vulnerability discovery, symbolic constraint & cryptographic posture auditing, QEMU digital twin emulation, and 24/7 SIEM telemetry — backed by persistent PostgreSQL, Advanced+ zero-trust defenses, and multi-tenant RBAC.**

![TypeScript](https://img.shields.io/badge/TypeScript-5.9-blue)
![Next.js](https://img.shields.io/badge/Next.js-16.4-black)
![Database](https://img.shields.io/badge/PostgreSQL-16-informational)
![Security](https://img.shields.io/badge/Security-Advanced%2B-emerald)
![Tests](https://img.shields.io/badge/Tests-180%20Passing-brightgreen)

---

## Executive Overview

**SentinelForge** (`Automated-Firmware-security`) is an end-to-end automated firmware and hardware security workbench engineered for embedded security teams, IoT manufacturers, and PSIRT analysts. Rather than emitting opaque vulnerability scores, SentinelForge ingests real uploaded firmware binaries, orchestrates multi-engine analysis across a worker pipeline, and reconciles corroborated evidence into an auditable findings queue graded with explicit confidence tiers (`Confirmed`, `Likely`, `Unconfirmed`).

Anything that cannot be empirically proven from the supplied binary, target, or signed hardware attestation is reported transparently as unverified/not-run—never fabricated.

---

## Core Architecture & Capabilities

### 1. Multi-Engine Firmware Analysis Pipeline (`apps/workers`)
- **Ingestion, Acquisition & Safe Unpack (`acquisition.ts`, `unpack.ts`):** SHA-256 tenant deduplication, magic-byte inspection, decompression-bomb protection, path-traversal sanitization, and debug-backdoor checks.
- **Static, Taint & Symbolic Feasibility (`static.ts`, `taint.ts`, `symbolic.ts`, `binary.ts`, `binaryIntel.ts`):** Dangerous sink/credential scanning, taint propagation, and bounded symbolic constraint path analysis separating guarded `sizeof()` bounds from exploitable overflows.
- **Cryptographic, Kernel & Root-of-Trust Auditing (`cryptoAudit.ts`, `kernelAudit.ts`, `rootOfTrust.ts`, `updateVerify.ts`):** Evaluates weak ciphers/PRNGs, NX/PIE/StackProtector/KASLR/RWX binary hardening flags, measured boot / RoT posture, and Ed25519/ECDSA signed OTA update manifests.
- **SBOM, CVE Radar & Threat Calibration (`sbom.ts`, `nday.ts`, `genome.ts`, `consensus.ts`, `threatCorrelation.ts`):** CycloneDX SBOM + VEX generation, NVD N-day correlation, firmware family fingerprinting, EPSS/SSVC prioritization, and calibrated `A+`–`F` composite risk grading.
- **Dynamic Twin & Protocol Verification (`emulator.ts`, `qemu.ts`, `fuzz.ts`, `protocol.ts`, `iotAudit.ts`, `patchVerify.ts`):** ELF-derived QEMU digital twin sessions (`EMULATOR_QEMU=1` opt-in for real execution), snapshot replay, coverage-guided fuzzing, BLE/MQTT/Modbus protocol probing, and cryptographic patch diff verification.

### 2. Advanced+ Platform & Application Security (`apps/api`, `apps/web`)
- **Zero-Trust Auth & RBAC (`auth.ts`, `routes/auth.ts`, `middleware/rbac.ts`):** Memory-held JWT access tokens (never stored in `localStorage`), AES-256-GCM sealed `HttpOnly` refresh cookies with rotation reuse detection, Google OAuth 2.0 (redirect + GIS token verification with HMAC single-use state), mandatory TOTP 2FA + 10 single-use recovery codes, Enterprise SAML/OIDC SSO hooks, and 5-role tenant RBAC (`Owner`, `Admin`, `Analyst`, `Viewer`, `Auditor`).
- **Edge & API Hardening (`middleware/security.ts`, `next.config.js`):** HTTP request-smuggling (`Content-Length` + `Transfer-Encoding`) rejection, path/query probe WAF guards, strict `application/json` content-type enforcement, cross-site origin guards, prototype-pollution/depth limits, AES-256-GCM firmware blob encryption at rest (`FIRMWARE_ENC_KEY`), strict CSP, HSTS, `X-Frame-Options: DENY`, and `Permissions-Policy`.
- **Tamper-Evident Audit Chain:** Every state-changing tenant event writes to a keyed JWS/SHA-256 hash-chained PostgreSQL audit ledger (`packages/db`).

### 3. Hardware-Grade Interactive Operations Console (`apps/web`)
- **Full-Screen 3D Auth Portal (`/login`, `/signup`):** Seamless full-bleed 3D hardware Auto-Tour backdrop (`AuthVideoStage.tsx`) cycling across 6 hardware security plates (`reel-1.jpg`–`reel-6.jpg`) behind a frosted obsidian auth vault with single Google Sign-In and TOTP step-up.
- **Obsidian Workspace Rail & 14 Integrated Modules (`Nav.tsx`):**
  - **Command Center:** Overview (`/`), Operations Dashboard (`/dashboard`), Firmware Intake (`/intake`), Live SIEM & Watchdog (`/telemetry`), Spatial XR Blocks (`/xr`).
  - **Hardware & Twin:** Fleet Devices (`/devices`), Android & IoT Device Lab (`/lab`), QEMU Digital Twin Emulator (`/emulator`).
  - **Offense & Compliance:** Attack Simulation (`/attacks`), Endpoint Security Audit (`/audit`), N-Day CVE Radar (`/radar`), Evidence Reports (`/reports`).
  - **Intelligence & Admin:** Autonomous Security Copilot (`/copilot`), Account & Team Governance (`/account`), Finding Evidence Detail (`/findings/[id]`).
- **Interactive 3D Hardware Video Stage & Field Reel (`Interactive3DModelStage.tsx`, `DeviceReel.tsx`):** 6 interactive hardware twins with exploded Z-depth mesh layers, probe telemetry hotspots, timeline scrubbing, speed/zoom controls, and Auto-Tour playback—paired with DPR-capped offscreen-cached canvas rendering (`PageCanvas.tsx`) and `next/dynamic` code splitting.

---

## Repository Architecture

| Workspace / File | Responsibility |
|---|---|
| `apps/web` | Next.js 16 App Router UI (`:3006` 24/7, `:3005` dev) — standalone auth portal, vertical rail navigation, interactive 3D video twin, Recharts/canvas telemetry |
| `apps/api` | Express 5 + WebSocket API (`:4001` 24/7, `:4000` dev, Vercel Serverless `api/index.mjs`) — auth, OAuth, RBAC, firmware intake, pipeline orchestration, SIEM ops |
| `apps/workers` | 21 specialized static, symbolic, cryptographic, kernel, protocol, fuzzing, QEMU, and consensus analysis stages |
| `packages/db` | PostgreSQL 16 schema (`schema.sql`) and idempotent migrations (`migrate-002.sql` … `migrate-013.sql`) |
| `packages/graph-service` | Attack-graph builder, force layout engine, and shortest-path exploitation chain solver |
| `packages/mcp-servers` | Model Context Protocol (MCP) tool registry and EPSS scoring bridge |
| `packages/ui` | Shared UI primitives |
| `scripts/host-24x7.mjs` | 24/7 supervisor: boots persistent `embedded-postgres` (`.pgdata/postgres`), applies SQL migrations, and runs API + Web |
| `turbo.json`, `vercel.json`, `vercel.api.json` | Turborepo v2 task pipeline and dual Vercel deployment configurations (`sentinelforge` web + `sentinelforge-api` serverless API) |

---

## Quick Start

### 1. Install & Build Workspaces

> **Note:** `apps/web` resolves React `19.2.3` from the root hoisted `node_modules`; `apps/web/scripts/check-deps.js` verifies single-React-tree integrity before every build.

```bash
npm install
npm run build:workspaces
```

### 2. Run the 24/7 Supervised Stack (PostgreSQL + API + Web)

Boots persistent UTF-8 PostgreSQL on `127.0.0.1:5432/sentinelforge`, synchronizes `.env` runtime secrets, applies `packages/db` migrations, and supervises the API (`:4001`) and Next.js console (`:3006`):

```bash
node scripts/host-24x7.mjs
```

On Windows PowerShell (background launcher) or via PM2:

```powershell
powershell -ExecutionPolicy Bypass -File host-local.ps1
powershell -ExecutionPolicy Bypass -File host-local.ps1 -Stop
# or via PM2:
pm2 start ecosystem.config.cjs --env production
```

For Google OAuth, external PostgreSQL, firmware encryption at rest, or QEMU execution, configure root `.env` from [`.env.example`](./.env.example) (`GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `DATABASE_URL`, `SSO_IDP_LOGIN_URL`, `GEMINI_API_KEY`, `OPENAI_API_KEY`) plus optional `FIRMWARE_ENC_KEY` and `EMULATOR_QEMU`.

### 3. Development Mode (Manual Terminals)

```bash
npm --prefix apps/api run dev     # Express + WS API (default :4000)
npm --prefix apps/web run dev     # Next.js console (default :3005)
```

---

## Verification, Tests & CI

All 5 workspaces carry automated checks (`180` total passing tests):

```bash
npm run typecheck
npm run test:workspaces
npm run audit:prod
```

- **CI Pipeline (`.github/workflows/ci.yml`):** Executes dependency checks, workspace builds, TypeScript verification, all 5 workspace test suites (including real `embedded-postgres` integration tests), high-severity production dependency audits, and secret scanning.
- **24/7 Watchdog (`.github/workflows/watchdog.yml`):** Scheduled health, database readiness (`/ready`), HSTS, and `X-Content-Type-Options: nosniff` verification against live production endpoints.

---

## Additional Documentation

- [Security Architecture & Threat Model](./SECURITY.md)
- [Live Deployment Guide (Vercel + PostgreSQL)](./DEPLOY_LIVE.md)
- [Database Schema & Migrations](./packages/db/README.md)
