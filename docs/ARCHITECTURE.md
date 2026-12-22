# SentinelForge Architecture

This document describes the runtime architecture, data flow, data model, and the
performance/scalability review performed for the requirements 10–17 upgrade.
All statements here describe the code in this repository; security controls and
their audit status are covered in [`SECURITY.md`](./SECURITY.md).

## 1. System Context

SentinelForge is a multi-tenant, evidence-backed firmware and IoT security
workbench. It has five deployable/runtime pieces:

```
                 ┌──────────────────────────────────────────────┐
  Browser  ─────▶│ apps/web — Next.js 16 App Router (:3005)     │
                 │  • 13 workspaces + module guides             │
                 │  • /api/proxy/[...path] reverse proxy        │
                 │  • memory-only JWT access token              │
                 └───────────────┬──────────────────────────────┘
                                 │ HTTPS / WSS (/v1/*)
                                 ▼
                 ┌──────────────────────────────────────────────┐
  Clients  ─────▶│ apps/api — Express 5 + ws (:4001 / :4000)    │
                 │  • Auth/RBAC, attestation gate, rate limits  │
                 │  • pipeline orchestration, dynamic engines   │
                 │  • SIEM/WS hub, watchdog, self-scanner, LB    │
                 └───────┬──────────────────────────────┬───────┘
                         │                              │
                         ▼                              ▼
        ┌──────────────────────────────┐   ┌──────────────────────────────┐
        │ packages/db / PostgreSQL 16  │   │ @sentinelforge/workers       │
        │ schema + migrations 002–014  │   │  static, unpack, symbolic,   │
        │ tenant-scoped durable state  │   │  crypto/kernel/RoT, fuzz,    │
        └──────────────────────────────┘   │  QEMU twin, consensus        │
                                           └──────────────────────────────┘
                         ┌──────────────────────────────┐
                         │ packages/graph-service       │
                         │ attack graph + path solving  │
                         └──────────────────────────────┘
                         ┌──────────────────────────────┐
                         │ packages/mcp-servers         │
                         │ MCP tool registry + EPSS     │
                         └──────────────────────────────┘
```

External services are optional and never required to boot: managed PostgreSQL,
Google/GitHub OAuth, NVD/CIRCL/MITRE live CVE lookups, EPSS feeds, optional
QEMU binary (`EMULATOR_QEMU=1`), and an optional LLM endpoint for Copilot.

## 2. Repository Layout

| Path | Role |
|---|---|
| `apps/web` | Next.js 16 App Router console, static pages, reverse proxy, client runtime/advisor helpers |
| `apps/api` | Express 5 API, WebSocket hub, auth/RBAC, pipeline orchestration, dynamic attack/posture engines, self-scanner, watchdog, load balancer |
| `apps/workers` | Analysis worker library invoked by the API pipeline and tests |
| `packages/db` | PostgreSQL schema (`schema.sql`) and idempotent migrations `migrate-002.sql` … `migrate-014.sql` |
| `packages/graph-service` | Attack-graph builder, layout, shortest-path solver |
| `packages/mcp-servers` | MCP tool registry and EPSS scoring bridge |
| `apps/e2e` | Node test-runner E2E suite (no browser dependency) |
| `scripts/host-24x7.mjs` | Local 24/7 supervisor: embedded persistent PostgreSQL, env bootstrap, API + web |
| `k8s/` | Kubernetes manifests for API, web, workers, PostgreSQL, ingress, network policy |
| `vercel.json`, `vercel.api.json` | Dual-project Vercel deployment configs (web and API) |

## 3. API Layer (`apps/api`)

Entry points:

- `src/index.ts` — binds HTTP server, attaches the WebSocket hub
  (`/v1/ops/ws`), starts watchdog and self-scanner loops, and performs graceful
  shutdown (`SIGINT`/`SIGTERM`: stop loops, close WS, drain HTTP, close pool).
- `src/app.ts` — Express app: Helmet/CSP/security headers, CORS allowlist,
  smuggling/path/header guards, JSON content-type enforcement, 12 MB body limit,
  prototype-pollution/depth guards, request-id + latency logging, tiered rate
  limiters, cookie parsing, `/health`, `/ready`, `/v1/modules`, routers.
- `api/index.mjs` — Vercel serverless handler; runs schema initialization then
  delegates to the Express app.

Key services (`src/services/`):

| Service | Responsibility |
|---|---|
| `deviceAssurance.ts` | SBOM component/advisory correlation (`correlateCveSignals`), CWE class precedents, evidence-graded zero-day assessment helpers, explicit score bases |
| `dynamicAttackEngine.ts` | Target-tailored attack vector catalog and execution against real worker primitives (endpoint hardening audit, protocol fuzzing, online CVE lookup) |
| `dynamicPostureEngine.ts` | Live posture/readiness recommendations derived from org devices, critical findings, and SIEM chain status |
| `loadBalancer.ts` | Application-level multi-node pool selection (`round-robin`, `least-connections`, `weighted-response-time`) and circuit breaking |
| `selfScanner.ts` | 24/7 self-audit of route RBAC, CSP/security headers and dependency policy, with manual trigger/toggle |
| `watchdog.ts` | Watchdog diagnostics and incident capture with interval loop |
| `threatCorrelation.ts` | Threat-intelligence correlation helpers used by radar/ops |

Persistence: every query goes through `src/db.ts` + `src/store.ts`. With
`DATABASE_URL` set the API uses PostgreSQL (TLS enforced for non-local hosts);
without it, a clearly scoped in-memory store is used for development and tests.
In-memory registries have explicit bounds (SIEM events per org, pipeline metric
samples per org, WebSocket clients, proxy rate buckets, spatial presence TTL).

## 4. Analysis Pipeline & Workers

`POST /v1/pipeline/runs` requires authentication, `scan:run`, and an
org-scoped attestation row (`x-attestation-id`). A run loads the stored firmware
blob and executes the worker stages in `apps/workers/src/stages/`:

- `acquisition.ts` / `unpack.ts` — SHA-256 ingestion, magic detection, bounded
  decompression/unpacking probes, path-traversal sanitization.
- `static.ts` / `binary.ts` / `binaryIntel.ts` — strings, ELF/binary metadata
  (architecture/endianness/ISA), entropy, hardening observations.
- `zeroDayHeuristic.ts` / `zeroDayAssessment.ts` — heuristic signals graded
  with corroboration (symbolic guards can suppress uncorroborated hits).
- `symbolic.ts` / `taint.ts` — bounded symbolic feasibility and taint paths.
- `cryptoAudit.ts` / `kernelAudit.ts` / `rootOfTrust.ts` / `updateVerify.ts` —
  crypto/key/boot-chain and update-manifest audits.
- `sbom.ts` / `nday.ts` / `genome.ts` / `consensus.ts` — CycloneDX 1.5 SBOM +
  VEX, N-day correlation, EPSS/SSVC prioritisation, and the canonical
  `confidenceOf(engines)` consensus rule (two independent engine families
  required for `Confirmed`).
- `emulator.ts` / `qemu.ts` / `fuzz.ts` / `protocol.ts` / `iotAudit.ts` /
  `patchVerify.ts` — QEMU twin execution (opt-in), bounded protocol fuzzing,
  IoT/patch verification.

Findings are reconciled per run via a database sequence
(`analysis_run_seq`, migration 012) so concurrent runs cannot resurrect or delete
each other's findings; manually filed findings (`source = 'manual'`) are never
pruned by analysis reconciliation.

### Evidence and honesty model

The pipeline and ops engines never fabricate a CVE, CVSS, EPSS, or confirmed
zero-day status:

- `matchKind` distinguishes `sbom-direct` (published advisory matched to a
  component version) from `cwe-precedent` (a public CWE class reference, not a
  target confirmation).
- `confirmedZeroDay` is `true` only when independent evidence establishes an
  uncatalogued flaw on the target; no correlation path sets it automatically.
- Precedent matches carry `zeroDayClassCandidate: true` and
  `cvssBasis: 'class-estimate'`.
- Scores carry a basis: `published-nvd` (real published NVD base score),
  `severity-class-estimate` (labeled class estimate), or `none` (0, unmeasured).
- Unnamed hunt candidates have `epss: null` with an explicit note; EPSS is only
  applicable to published CVEs.
- Event metrics record their basis (for example `riskScoreBasis:
  'heuristic-composite'`, `epssBasis: 'not-applicable-no-cve'`,
  `confidenceBasis: 'workers-consensus-confidenceOf'`, `cvssBasis`).

## 5. Web Layer (`apps/web`)

The console is a Next.js 16 App Router application with 29 static routes and one
dynamic route (`/findings/[id]`) plus a dynamic proxy route:

- Workspaces: `/` (auth portal/overview), `/dashboard`, `/intake`, `/telemetry`,
  `/devices`, `/lab`, `/emulator`, `/attacks`, `/audit`, `/radar`, `/reports`,
  `/copilot`, `/account`, `/findings/[id]`.
- Module guides: `/attacks/playbooks` and `*/guide` pages for intake, telemetry,
  devices, lab, emulator, audit, radar, reports, copilot.
- API reverse proxy: `app/api/proxy/[...path]/route.ts` forwards only
  `/v1/*`, `/health`, `/ready`; enforces same-origin on mutating requests,
  method allowlist, smuggling-header rejection, path traversal/probe blocking,
  pinned upstream origin, header stripping, 16 MB request / 32 MB response
  guards, 25 s upstream timeout, per-IP rate limiting, and security response
  headers. Upstream resolves from `INTERNAL_API_URL`, then
  `NEXT_PUBLIC_API_URL`, then in production a documented default fallback,
  otherwise `http://127.0.0.1:4001`.

Client architecture:

- `app/components/AppShell.tsx` — navigation shell with skip-to-content link,
  `<main id="sf-main-content" tabIndex={-1}>` landmark, route-aware links.
- `app/components/MultiPageWorkspace.tsx` — URL-synced (`?view=`) partitioned
  workspaces with tablist/tab/tabpanel roles, keyboard navigation, print-all
  mode, and focus restoration.
- `app/components/ModuleGuidePage.tsx`, `ManualCommandPanel.tsx` — per-module
  guidance and copyable CLI examples.
- `app/components/RenderBoundary.tsx`, `lib/useHydrated.ts`,
  `lib/useSafeReducedMotion.ts` — hydration-safe rendering and live
  `prefers-reduced-motion` tracking.
- 3D/canvas components (`StoryScene`, `Interactive3DModelStage`,
  `PageCanvas`, `DeviceBenchModel`, etc.) are loaded as split client layers and
  are decorative (`aria-hidden`) with textual equivalents in the surrounding UI.
- `app/lib/dynamicRuntime.ts` / `dynamicWorkspaceAdvisor.ts` — client helpers
  calling `/v1/ops/attacks/*` and `/v1/ops/posture/live-recommendations`.
- `next.config.js` — production CSP/HSTS/X-Frame-Options/Permissions-Policy,
  one-year immutable caching for `/_next/static/*`, AVIF/WebP images,
  `optimizePackageImports`, console stripping excluding warnings/errors, no
  production browser source maps.

## 6. Data Model (`packages/db`)

Tested migrations are idempotent and applied in order (`schema.sql` then
`migrate-002.sql` … `migrate-014.sql`):

| Object | Purpose |
|---|---|
| `orgs`, `users` | Tenants and accounts; roles `Owner/Admin/Analyst/Viewer/Auditor` |
| `auth_audit` | Keyed audit trail; migrations add `target_id` |
| `devices`, `attestations` | Registered targets and org-scoped authorization records |
| `firmware`, `firmware_blobs` | Metadata and encrypted-or-honestly-flagged bytes (`SFENC1` AES-256-GCM marker) |
| `findings` | Corroborated findings; unique per `(org_id, firmware_id, title)` with provenance `source`, `analysis_run_seq`, `applied_run_seq` sequencing to protect concurrent runs |
| `refresh_tokens`, `revoked_access_tokens`, `recovery_codes` | Refresh rotation/revocation, access denylist, hashed single-use recovery codes |
| `emulator_sessions`, `pipeline_runs` | Tenant-scoped runtime state (`org_id` columns from migration 004) |
| `siem_events` | Hash-chained (`prev_hash`, `entry_hash`) SIEM events; migration 014 preserves historical rows on user/org deletion |
| `watchdog_incidents`, `spatial_presence` | Watchdog incidents and XR presence (45 s TTL enforced in API) |

## 7. Performance & Scalability Review (Requirement 11)

Reviewed: API request path, in-memory registries, DB query patterns, WebSocket
hub, proxy, worker stages, and Next.js build/runtime.

Confirmed already in good shape (kept, verified by tests):
- Rate limiting on auth/session/copilot/analysis/mutation/system/proxy surfaces.
- Bounded in-memory state with explicit eviction/TTL; SIEM event counts capped
  per org; pipeline metric retention capped per org.
- WebSocket hub limits clients (`MAX_WS_CLIENTS = 250`), payload size (8 KB),
  buffered output (512 KB), requires origin allowlist + valid access token +
  revocation check, and pings every 30 s with dead-client reaping.
- Proxy strips hop-by-hop headers, bounds payloads/time, pins the upstream
  origin, and prevents self-looping.
- Next.js hashed static assets are immutable-cached; heavy 3D libraries are
  split/optimized; production builds drop browser source maps.
- Pipeline dedupes duplicate analysis findings via unique index + run sequence;
  DB indexes cover tenant, firmware/confidence, and audit lookups.

Changes made:
- Removed empty org rooms from the in-memory `spatialRooms` map after the last
  presence entry leaves/expires, avoiding unbounded key retention.
- Documented the database sequence reconciliation model for concurrent runs
  (migration 012) and verified index coverage.
- Added explicit basis metadata to event metrics rather than recomputing or
  approximating values at read time.

Known scaling limits (documented, acceptable for current deployment targets):
- In-memory fallback state is single-process and is not a production store;
  production must set `DATABASE_URL`.
- Application load-balancer node health and rate-limit counters are in-process
  per API instance; at multi-instance scale the edge/ingress should also rate
  limit and balance, and the LB self-view is per replica.
- Vercel serverless functions are not long-lived WebSocket servers; deploy the
  API as a long-running Node process (docker/VM/k8s) when `/v1/ops/ws` is needed.

## 8. Reliability & Failure Handling

- `/health` is liveness; `/ready` checks DB reachability and reports honest
  persistence mode (`postgres` vs `memory`), returning 503 when probing fails.
- Graceful shutdown drains HTTP and closes the pool.
- Internal live lookups (NVD/CIRCL/MITRE/EPSS) are best-effort and bounded;
  tests and code handle offline/unavailable upstreams without fabricating data.
- Pipeline run failures are persisted with status `failed` and a bounded error
  string.
- Production demo routes/profiles (`/v1/graph/demo`, `/v1/radar/demo`,
  `/v1/findings/demo`, pipeline `profile: 'demo'`, Copilot demo graph) are
  gated by `NODE_ENV !== 'production' || ALLOW_DEMO_ROUTES === '1'`.

## 9. Related Documentation

- API reference: [`API.md`](./API.md)
- Deployment: [`DEPLOYMENT.md`](./DEPLOYMENT.md)
- Security audit & threat model: [`SECURITY.md`](./SECURITY.md)
- UX/accessibility review: [`UX_ACCESSIBILITY.md`](./UX_ACCESSIBILITY.md)
- Testing guide: [`TESTING.md`](./TESTING.md)
