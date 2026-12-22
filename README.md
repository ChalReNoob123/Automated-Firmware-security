# SentinelForge — Autonomous IoT & Firmware Security OS

**Evidence-backed firmware vulnerability discovery, dynamic target-adaptive attack synthesis, dynamic posture calibration (`dynamicPostureEngine.ts`), `48` zero-day & critical adversary vectors, symbolic constraint & cryptographic posture auditing, QEMU digital twin emulation, and 24/7 SIEM telemetry — backed by persistent PostgreSQL 16, zero-trust RBAC, and SSR-hardened multi-page workspaces.**

![TypeScript](https://img.shields.io/badge/TypeScript-5.9-blue)
![Next.js](https://img.shields.io/badge/Next.js-16.4-black)
![Database](https://img.shields.io/badge/PostgreSQL-16-informational)
![Security](https://img.shields.io/badge/Security-Advanced%2B-emerald)
![Tests](https://img.shields.io/badge/Tests-270%20Passing-brightgreen)

---

## Executive Overview

**SentinelForge** (`Automated-Firmware-security`) is an end-to-end automated firmware, hardware bus, and protocol security workbench built for embedded security teams, IoT manufacturers, and PSIRT analysts. Every uploaded firmware image, registered USB/Wireless device, and dynamic worker test routes through multi-engine analysis and reconciles corroborated findings into explicit confidence tiers (`Confirmed`, `Likely`, `Unconfirmed`).

Anything that cannot be empirically proven from the supplied binary, live target telemetry, or hardware attestation is reported transparently as unverified/not-run—never fabricated.

---

## Core Architecture & Capabilities

### 1. Dynamic Engines & 48 Critical/Zero-Day Attack Vectors (`apps/api`, `apps/web`)
- **Dynamic Attack Synthesis & Execution Engine (`apps/api/src/services/dynamicAttackEngine.ts`, `apps/web/app/lib/dynamicRuntime.ts`):** Queries tenant devices, binaries, and findings to dynamically generate target-tailored attack vectors (`GET /v1/ops/attacks/dynamic-catalog`) and executes real worker protocol fuzzers (`MQTT`, `BLE_GATT`, `MODBUS`), endpoint hardening audits, and online CVE checks (`POST /v1/ops/attacks/dynamic-run`).
- **Dynamic Posture & Readiness Advisor (`apps/api/src/services/dynamicPostureEngine.ts`, `apps/web/app/lib/dynamicWorkspaceAdvisor.ts`):** Evaluates real-time PostgreSQL device mapping, confirmed critical finding exposure, and SIEM hash-chain status (`GET /v1/ops/posture/live-recommendations`) to compute actionable remediation steps inside `/dashboard`.
- **48 Self-Contained Zero-Day & Critical Scenarios (`apps/web/app/attacks/scenarios.ts`):** Safe internal fixtures & attested QEMU twin replay scenarios executed with legitimate tooling commands covering Mirai telnetd, BLE GATT, MQTT, OTA downgrade, DNS exfil, TLV stack overflow, IPC UAF, JTAG/UART, CGI traversal, PRNG prediction, UPnP wrap, format string, RPC deserialization, TOCTOU flash race, DMA/TrustZone, U-Boot env, kernel ioctl, WPA2 KRACK, EMFI glitching, SMC escape, eBPF verifier, DHCP Option-43, SOAP XXE, NVRAM races, UEFI SMM callout, SWD SRAM, Matter/Thread PASE, Edge NPU ONNX/TFLite, OPC-UA PubSub, eMMC RPMB, PCIe Option ROM, MPU/PMP escape, TLS 1.3 0-RTT, UDS seed-key, OCI `/proc/self/exe`, OTA `bsdiff`, plus Zigbee Touchlink, Z-Wave S0, LoRaWAN ABP, Modbus/TCP, PROFINET DCP, ONVIF/RTSP, IEC 61850 GOOSE, BLE Mesh provisioning, TR-069 CWMP, CUPS IPP, HL7 MLLP, and CoAP block-wise DoS.
- **Live Online CVE/CVSS Verification (`apps/api/src/intel.ts`, `CveVerifyPanel.tsx`):** Checks generated CVE & CVSS v4 IDs live against NVD v2, CIRCL, and MITRE databases; when novel flaws lack an existing public CVE, surfaces conceptual exploitation mechanics and remediation steps.

### 2. Multi-Engine Firmware & Hardware Analysis (`apps/workers`)
- **Ingestion & Safe Unpack (`acquisition.ts`, `unpack.ts`):** SHA-256 deduplication, magic-byte inspection, decompression-bomb protection, and path-traversal sanitization.
- **Static, Zero-Day Heuristics, Taint & Symbolic Feasibility (`static.ts`, `taint.ts`, `symbolic.ts`, `binary.ts`, `binaryIntel.ts`):** Dangerous sink/secret scanning, zero-day pattern heuristics (`CWE-78/120/367/502/190`), and bounded symbolic constraint path solving.
- **Crypto, Kernel & Root-of-Trust (`cryptoAudit.ts`, `kernelAudit.ts`, `rootOfTrust.ts`, `updateVerify.ts`):** Audits NX/PIE/StackProtector/KASLR/RWX flags, measured boot / RoT posture, and signed OTA manifests.
- **SBOM, CVE Radar & Consensus Calibration (`sbom.ts`, `nday.ts`, `genome.ts`, `consensus.ts`, `threatCorrelation.ts`):** CycloneDX 1.5 SBOM + VEX generation, N-day correlation, EPSS/SSVC prioritization, and `A+`–`F` composite risk grading.
- **Digital Twin & Hardware Connectivity (`emulator.ts`, `qemu.ts`, `fuzz.ts`, `protocol.ts`, `iotAudit.ts`, `UsbConnector.tsx`):** WebUSB + Web Bluetooth/BLE hardware discovery paired with QEMU twin execution (`EMULATOR_QEMU=1`), snapshots, and repro crash bundles.

### 3. Multi-Page Workspace Architecture, 3D GUI & SSR Hydration (`apps/web`)
- **13 Partitioned Workspaces (`MultiPageWorkspace.tsx`):** Eliminates dense vertical clutter across all major views (`Dashboard`, `Firmware Intake`, `SIEM & Watchdog`, `Devices`, `Device Lab`, `Emulator`, `Attack Sim`, `Endpoint Audit`, `CVE Radar`, `Reports`, `Copilot`, `Account`, `Finding Detail`) with animated Framer Motion pill indicators, `Top Tabs` / `Sidebar Index` (`sf_mp_layout_v1`), interactive `Page Index`, `All Pages` print-all mode, URL `?view=` syncing, `[` / `]` keyboard navigation, and `<RenderBoundary>` isolation.
- **10 Dedicated Interactive Guides & Manual CLI Panels (`ModuleGuidePage.tsx`, `ManualCommandPanel.tsx`):** Complete interactive playbooks (`/attacks/playbooks`, `/*/guide`) and copyable `curl` CLI automation panels inside every operational module.
- **3D Hardware Twins, Igloo Crystalline WebGL, 4K Transitions & Executive Footer (`StoryScene.tsx`, `Interactive3DModelStage.tsx`, `AuthVideoStage.tsx`, `PageCanvas.tsx`, `RouteCurtain.tsx`, `Footer.tsx`):** Faceted GLSL crystalline dispersion monolith shaders (`CRYSTAL_F`), hairline spatial corner brackets, 6 Auto-Tour 3D hardware twins behind a full-bleed Auth Portal, perspective-projected 3D polyhedron canvas physics with gyroscopic orbital frames at up to 120Hz, zero-reflow `WeakMap`-cached `glassGlow`, `Ctrl/⌘+K` command search (`MenuOverlay.tsx`), editorial typography (`Inter` / `Space Grotesk` / `JetBrains Mono`), and structured `v3.5` enterprise footer.
- **Hardened SSR Hydration (`useHydrated.ts`, `useSafeReducedMotion.ts`):** Backed by `useSyncExternalStore` with zero `dynamic(..., { ssr: false })` Suspense bailouts and deterministic server/client timestamps.

### 4. Zero-Trust Security, 24/7 Self-Scanner & Load Balancer (`apps/api`, `apps/web`)
- **Auth & RBAC:** Memory-held JWT access tokens, AES-256-GCM sealed `HttpOnly` refresh cookies with family reuse revocation, Google OAuth 2.0 + mandatory TOTP 2FA / recovery codes, SAML/OIDC hooks, and 5-role tenant RBAC.
- **Application Load Balancer & Continuous 24/7 Self-Scanner (`loadBalancer.ts`, `selfScanner.ts`):** Runtime circuit-breaking multi-node strategy selection (`round-robin`, `least-connections`, `weighted-response-time`) alongside continuous CSP, CORS, JWT, rate-limit, and RBAC self-audits surfaced in `/telemetry` and `/reports`.
- **Reverse Proxy & Tamper-Evident Audit Chain:** Request smuggling (`Content-Length` + `Transfer-Encoding`) rejection, encoded URL/path traversal WAF guards, AES-256-GCM firmware storage (`FIRMWARE_ENC_KEY`), and SHA-256 hash-chained PostgreSQL audit logs (`packages/db`).

---

## Repository Layout

| Workspace / File | Responsibility |
|---|---|
| `apps/web` | Next.js 16 App Router UI (`:3006` 24/7, `:3005` dev) — Multi-Page workspaces, dynamic runtime client, 3D hardware twins, 4K transitions |
| `apps/api` | Express 5 + WebSocket API (`:4001` 24/7, `:4000` dev, Vercel Serverless `api/index.mjs`) — Dynamic attack engine, RBAC, SIEM, LB, self-scanner |
| `apps/workers` | Static, symbolic, heuristic, crypto, kernel, protocol fuzzing, QEMU, and consensus analysis workers |
| `packages/db` | PostgreSQL 16 schema (`schema.sql`) and idempotent migrations (`migrate-002.sql` … `migrate-013.sql`) |
| `packages/graph-service` | Attack-graph builder, force layout engine, and shortest-path exploitation chain solver |
| `packages/mcp-servers` | Model Context Protocol (MCP) tool registry and EPSS scoring bridge |
| `packages/ui` | Shared UI primitives |
| `scripts/host-24x7.mjs` | 24/7 supervisor: boots persistent PostgreSQL 16 (`.pgdata/postgres`), applies migrations, and runs API + Web |
| `turbo.json`, `vercel.json`, `vercel.api.json` | Turborepo task pipeline and dual Vercel deployment configurations (`sentinelforge` + `sentinelforge-api`) |

---

## Quick Start

### 1. Install & Build Workspaces

> **Note:** `apps/web` resolves React `19.2.3` from the root hoisted `node_modules`; `npm run check:deps` verifies single-React-tree integrity before every build.

```bash
npm install
npm run check:deps
npm run build:workspaces
```

### 2. Run the 24/7 Supervised Stack (PostgreSQL + API + Web)

```bash
node scripts/host-24x7.mjs
```

Web Console runs at `http://localhost:3006`, API + WebSocket server at `http://localhost:4001`, and persistent UTF-8 PostgreSQL at `127.0.0.1:5432/sentinelforge`. Configure root `.env` from [`.env.example`](./.env.example) for Google OAuth, external PostgreSQL, `FIRMWARE_ENC_KEY`, or `EMULATOR_QEMU=1`.

### 3. Development Mode

```bash
npm --prefix apps/api run dev     # Express + WS API (default :4000)
npm --prefix apps/web run dev     # Next.js console (default :3005)
```

---

## Verification & Test Suites

All workspaces plus live PostgreSQL and automated E2E checks pass:

```powershell
npm run typecheck
npm --prefix apps/web run typecheck
$env:DATABASE_URL=""; npm run test:workspaces
Remove-Item Env:DATABASE_URL -ErrorAction SilentlyContinue; npm --prefix apps/api run test -- tests/postgres.test.ts
npm run audit:prod

# Automated end-to-end (boots the built API + Next server on ephemeral ports):
npm run test:e2e:full   # builds workspaces, then runs apps/e2e
npm run test:e2e        # runs against an existing production build
```

The E2E suite (`apps/e2e/tests/e2e.test.mjs`) exercises health/modules, signup → login → TOTP,
device registration + attestation, firmware upload, pipeline run metrics, production demo-route
gating, dynamic attack catalog/execution, zero-day hunt/pentest/dossier honesty fields, Copilot
production demo-graph gating, Device Lab host probing, and built web pages/static caching headers.

---

## Additional Documentation

- [Nine-Part Expert Plan & Verification Matrix](./docs/EXPERT_PLAN.md)
- [Professional Plan for Requirements 10–17](./docs/PROFESSIONAL_PLAN.md)
- [Architecture Overview & Scalability Review](./docs/ARCHITECTURE.md)
- [API Reference](./docs/API.md)
- [Deployment Guide (Local, Vercel, Kubernetes)](./docs/DEPLOYMENT.md)
- [Security Audit & Threat Model](./docs/SECURITY.md)
- [UX & Accessibility Review](./docs/UX_ACCESSIBILITY.md)
- [Testing Guide](./docs/TESTING.md)
- [Security Architecture & Threat Model (project policy)](./SECURITY.md)
- [Live Deployment Guide (Vercel + PostgreSQL)](./DEPLOY_LIVE.md)
- [Database Schema & Migrations](./packages/db/README.md)
