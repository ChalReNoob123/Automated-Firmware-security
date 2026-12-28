# Testing Guide

SentinelForge uses layered automated tests so each workspace is verified in
isolation and the built system is verified end-to-end without requiring a
browser.

## 1. Quick Commands (repo root)

```bash
npm run typecheck          # root TypeScript project check
npm run build:workspaces   # builds workers, graph-service, mcp-servers, api, web
npm run test:workspaces    # web + workers + packages + api tests
npm run test:e2e           # requires a prior build; boots built API + Next
npm run test:e2e:full      # build:workspaces followed by test:e2e
npm run audit:prod         # production dependency audit (high/critical gate)
```

Notes:
- `test:workspaces` runs each package's own test command:
  - `apps/web`: `node --test tests/*.test.mjs`
  - `apps/workers`: `vitest run`
  - `packages/graph-service`: `vitest run`
  - `packages/mcp-servers`: `vitest run`
  - `apps/api`: `vitest run`
- API tests run with no `DATABASE_URL` by default and use the in-memory store.
  Set `DATABASE_URL` empty explicitly to avoid a local Postgres affecting
  expectations. The opt-in PostgreSQL integration test is
  `npm --prefix apps/api run test:pg` (`tests/postgres.test.ts`).
- E2E needs `npm run build:workspaces` first and uses ephemeral ports; it sets
  production mode and explicitly disables demo routes
  (`NODE_ENV=production`, `ALLOW_DEMO_ROUTES=''`, `DATABASE_URL=''`).

## 2. Test Layers & What They Prove

### 2.1 API unit/integration (`apps/api/tests/`, Vitest + supertest)
Suites:
- `api.test.ts` — core route flows, findings, firmware, pipeline basics.
- `account.test.ts` — account security: lockout, TOTP/recovery codes, password
  change, sessions, role changes, invite restrictions.
- `authz.test.ts` — RBAC matrix and attestation ordering/tenant scoping.
- `advanced_security.test.ts` — path traversal/SSRF/smuggling guards, MIME
  enforcement, cross-site origin guards, CSP/security headers, self-scan and
  security telemetry.
- `oauth_copilot.test.ts` — OAuth/SSO state handling and Copilot behavior
  including demo gating/honesty.
- `copilot_enhanced.test.ts` — Copilot chat/automate behavior.
- `cve_verify.test.ts` — live CVE verification behavior with offline handling.
- `dynamic_attack_engine.test.ts` — dynamic attack catalog/execution; assertions
  aligned with the honest class-precedent model (the only pre-existing API test
  file modified for the honesty goal).
- `load_balancer_self_scan.test.ts` — LB strategies/health and self-scanner.
- `postgres.test.ts` — opt-in real PostgreSQL persistence/migration test.
- `honesty_labels.test.ts` — **new**: verifies the corrected SBOM advisory map
  and version ranges (vulnerable and fixed boundaries), CWE-precedent labels,
  hunt candidate scoring model (`confidenceOf`, `epss: null`,
  `severity-class-estimate`), `confirmedZeroDay: false` invariant, dossier
  summary semantics, hardened pentest zero-CVSS/`basis: none`, and
  device-test/record default `cvss: 0`.
- `deep_hardening.test.ts` — **new**: atomic refresh-token and one-time-token
  consumption (including concurrent `/refresh` requests), SSO RelayState expiry
  and single use, CVE verifier partial-registry-outage/malformed indeterminate
  results (no false negative cache), cross-tenant reference rejection on
  hunt/device-tests/dynamic-run, omitted-input hunt honesty, `/siem/live` org
  scoping helper, paginated >2000-row audit-chain verification/tamper detection,
  and generic auth/OAuth error bodies.
- Plus additional route/quality/account suites exercised by `vitest run`.

### 2.2 Workers (`apps/workers/tests/`, Vitest)
- 8 test files / 77 tests covering ELF/architecture decoding, container
  unpacking probes, zero-day evidence grading, QEMU twin arch mapping, static
  and symbolic analysis, consensus rules, and related stages.

### 2.3 Packages
- `packages/graph-service`: 5 tests for graph building, layout, path solving.
- `packages/mcp-servers`: 8 tests for tool registry and EPSS bridge.

### 2.4 Web contract tests (`apps/web/tests/`, Node test runner)
10 files / 51 tests. These are source-level contract tests (no browser):
- `hydration.test.mjs` — SSR/hydration patterns and **pinned report tokens**
  (`CONFIRMED CVEs`, `EXECUTED TESTS`, `CycloneDX VEX 1.5`).
- `perf_help_ui.test.mjs` — help guide coverage, perf HUD, telemetry buffer,
  focus/help drawer behavior, pinned `AttackRunner.tsx` contracts.
- `attacks_reports_copilot.test.mjs` — attack runner, reports, Copilot panels.
- `dock_redesign.test.mjs`, `cache-memory.test.mjs`,
  `upgrade_device_triage_engine.test.mjs`,
  `round38_device_probe.test.mjs`, `round38_perf_web.test.mjs`,
  `check-deps.test.mjs` — UI structure, caching, triage, probes, dependency
  single-tree guard.
- `honesty_a11y.test.mjs` — **new**: verifies skip link/`<main>` landmark,
  `matchKind`-based honest report labels and estimate markers, no
  `confirmedZeroDay: true` in client code/commands, and honest verdict wording.

Pre-existing web tests are treated as contracts and are not modified for new
features.

### 2.5 Automated E2E (`apps/e2e/tests/e2e.test.mjs`, Node test runner)
Spawns the built API (`apps/api/dist/index.js`) and built Next server
(`next start`) on ephemeral ports in production mode, then exercises over HTTP:

1. **Health/modules/demo gating** — `/health`, `/v1/modules`, `/v1/graph/demo`
   and `/v1/radar/demo` return `404` in production.
2. **Full analyst workflow** — signup → login → TOTP verify → `/me`; register
   device → create attestation → upload firmware → pipeline run → poll status
   and real metrics; Copilot production gating; dynamic attack catalog/run
   (`cvssBasis`, no confirmed zero-day, empirical steps present); zero-day hunt
   honesty (`disclaimer`, `scoringModel`, candidate `epss: null` and
   `severity-class-estimate`, confidence, published vs class-precedent CVEs,
   `confirmedZeroDay: false`); hardened pentest (`overallPosture: 'hardened'`,
   zero confirmed CVEs); manual `device-tests/record` default `cvss: 0`;
   dossier summary (`confirmedZeroDays: 0`, `confirmedFindings`,
   `zeroDayClassCandidates`), hunt/pentest event metrics/bases; Device Lab host
   probe response shape.
3. **Built web app** — `/` and `/lab` render with CSP/security headers; static
   `_next/static` asset served with `max-age=31536000…immutable`.

No browser dependency is required; the suite validates the real production
builds and server-to-server behavior.

### 2.6 Dependency audit
`npm run audit:prod` runs `npm audit --workspaces --omit=dev --audit-level=high`
and is expected to report no high/critical production advisories (root
overrides pin patched versions where needed). Record the actual result in the
final verification notes.

## 3. Writing New Tests

- Add API integration tests under `apps/api/tests/*.test.ts` using supertest
  against `app` and the in-memory store (see `honesty_labels.test.ts` for a
  self-contained org/session helper with TOTP).
- Give tests that perform live external lookups (NVD/CIRCL/MITRE) a 30 s
  timeout and assert provenance fields rather than relying on network
  availability; offline lookups must not fabricate results. Prefer the
  `opts.fetchFn` seam or `setCveFetchForTest` so tests never depend on the
  public internet.
- Tests that mutate environment variables for a single case (e.g.
  `SSO_SHARED_SECRET`, `SSO_STATE_SECRET`, `GOOGLE_CLIENT_ID`, `DATABASE_URL`)
  must restore or delete them in `finally` so later cases are unaffected.
- Keep honesty invariants asserted:
  - never expect `confirmedZeroDay: true` from a correlation/precedent;
  - estimates carry a basis (`cvssBasis`, `metrics.*Basis`);
  - unnamed candidates have `epss: null`;
  - omitted scores default to `0`.
- Web source-contract tests live under `apps/web/tests/*.test.mjs`; do not edit
  pre-existing contract tests to accommodate feature changes if a compatible
  implementation is possible.
- E2E assertions that depend on data should be derived from real returned
  fields and avoid hard-coded environment-specific values.

## 4. Expected Results (last verified run)

| Suite | Command | Result |
|---|---|---|
| Root typecheck | `npm run typecheck` | clean |
| Build all workspaces | `npm run build:workspaces` | clean (31 web routes) |
| Web tests | part of `npm run test:workspaces` | 10 files / 51 tests pass |
| Workers tests | part of `npm run test:workspaces` | 8 files / 77 tests pass |
| Graph-service tests | part of `npm run test:workspaces` | 1 file / 5 tests pass |
| MCP servers tests | part of `npm run test:workspaces` | 1 file / 8 tests pass |
| API tests | part of `npm run test:workspaces` | 18 files / 148 tests pass |
| E2E (built production API + web) | `npm run test:e2e` | 3 tests pass |
| Production audit | `npm run audit:prod` | 0 vulnerabilities |

Exact counts may grow as tests are added; consult the command output for the
current numbers.
