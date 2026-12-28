# SentinelForge — Professional Plan for Requirements 10–17

Status: **complete** (this document is the working plan and the implementation record).
Scope: the eight follow-on requirements requested after the nine-part upgrade
(committed as `6ff5eac`). Each workstream lists what was reviewed, what was
found, what changed, and how it is verified. No claim in this document is
stronger than the evidence produced by the repository's own test suites.

> Ground rules used throughout:
> - Pre-existing `apps/web/tests/*.test.mjs` contracts stay untouched.
> - Nothing is fabricated: no invented CVEs, CVSS scores, EPSS values,
>   telemetry, or "confirmed" status. Estimates are labelled as estimates and
>   cite their basis.
> - Every fix lands with an automated regression test that would fail if the
>   behaviour regressed.

---

## 1. Workstream W10 — Cross-feature integration

**Goal:** all features interact seamlessly before deployment; bugs fixed.

**Method**
- Map the feature graph: auth/RBAC → devices → attestations → firmware intake →
  pipeline runs → findings → reports/dossier → attacks/emulator → Copilot →
  SIEM/audit → spatial presence → device lab.
- Trace shared contracts (ids, tenant scoping, confidence/priority rules,
  CVE correlation types, event ledger) across API, workers, web and E2E.
- Run the full suite plus the production-built E2E (real API + Next servers).

**Findings & fixes**
| # | Finding | Fix |
|---|---------|-----|
| I1 | CVE advisories were mapped to the wrong components (libxml2 CVE attributed to Dropbear, curl CVE to mbedTLS, Redis CVE to Mosquitto, HTTP/2 Rapid Reset attributed to a curl parser bug). | Replaced with verified, correctly-mapped NVD advisories (see W17 T1). |
| I2 | Hunt findings were persisted with confidence labels that disagreed with the web confidence gate (`confidenceOf(engines)`), producing false "mismatch" warnings. | Confidence is now computed by the canonical workers rule; stored verdict == derived verdict. |
| I3 | Device-test events stored a numeric CVSS even when nothing had been measured (fallbacks `8.4`, `8.6`, `8.0`, `7.5`). | Fallbacks are `0` with an explicit `cvssBasis` metric. |
| I4 | Dossier KPI `confirmedZeroDays` counted *findings* with confidence `Confirmed`, conflating "confirmed weakness" with "confirmed zero-day". | Summary now exposes `confirmedZeroDays` (true zero-day confirmations — none are auto-claimed), `zeroDayClassCandidates` (class precedents) and `confirmedFindings`; UI labels updated. |

**Verification:** `npm run test:workspaces`, `npm run test:e2e` (built servers),
plus the integration matrix in `docs/TESTING.md`.

---

## 2. Workstream W11 — Architecture, performance, scalability

**Goal:** confirm the system is built to scale and behaves under load.

**Reviewed:** API middleware order, rate limiters, queue bounds, in-memory
registries, WebSocket lifecycle, Next.js build config, proxy edge guards,
workers pipeline stages.

**Confirmed strengths**
- Global + auth + session + copilot + analysis + system + mutation rate
  limiters, all env-tunable, JSON 429 bodies.
- Pipeline runs use a bounded concurrency limiter; run docs persist through
  `queued → running → done|failed`.
- Worker stages cap inputs (scan bytes, lines, factors) and reuse cached
  plans; entropy/string extraction is bounded.
- WebSocket presence uses heartbeat sweeps and deletes dead sockets.
- Next config enables package-import optimisation, console stripping (errors
  kept), no browser source maps, AVIF/WebP, immutable static caching.

**Fixes**
| # | Finding | Fix |
|---|---------|-----|
| A1 | `spatialRooms` retained empty per-org maps after peers expired (slow leak in long-lived processes). | Empty rooms are deleted when the last peer expires. |
| A2 | Advisories and hunt candidates could produce numbers without provenance. | Provenance fields (`cvssBasis`, `epssNote`, `scoringModel`) added so downstream consumers can scale/aggregate honestly. |

**Scalability notes** are documented in `docs/ARCHITECTURE.md` (stateless API,
Postgres-backed documents, memory fallbacks with explicit caps, horizontal
scaling assumptions).

---

## 3. Workstream W12 — Security audit

**Goal:** find and resolve vulnerabilities.

**Reviewed:** `app.ts` middleware, `middleware/security.ts`, `rbac.ts`,
`auth.ts`, `store.ts`, `db.ts`, `ws.ts`, `firmwareCrypto.ts`, web `proxy.ts`,
`app/api/proxy/[...path]/route.ts`, `next.config.js`, route-level validation.

**Confirmed controls:** strict production secret requirements, AES-256-GCM
sealed refresh cookies with rotation/reuse detection, JWT access tokens in
memory only on the client, tenant-scoped store reads/writes, CSRF/origin
guards, host-header and traversal/smuggling guards, per-route Zod validation,
CSP/nosniff/frame-deny headers, encrypted firmware at rest when keyed (honest
`encryptedAtRest:false` otherwise), keyed audit chain.

**Fixes**
| # | Severity | Finding | Fix |
|---|----------|---------|-----|
| S1 | Medium | Reverse-proxy production fallback upstream was implicit (`https://sentinelforge-api.vercel.app` when no env var set). | Documented explicitly; `INTERNAL_API_URL`/`NEXT_PUBLIC_API_URL` remain the supported overrides (`docs/DEPLOYMENT.md`, `docs/SECURITY.md`). |
| S2 | Low | Host hardware probe endpoints were auth-only. | Kept auth-scoped by design (same-tenant, read-only, cached) and documented in the threat model. |
| S3 | Low | Empty spatial rooms retained (see A1). | Cleanup added. |

**Verification:** new security-boundary assertions in the API suite, existing
`advanced_security` suite, and `npm run audit:prod` (dependency audit).

---

## 4. Workstream W13 — Technical documentation

Deliverables (all in `docs/`):
- `ARCHITECTURE.md` — components, data flow, storage model, scaling.
- `API.md` — endpoint reference: auth, permissions, rate limits, payloads.
- `DEPLOYMENT.md` — environments, secrets, migrations, Vercel/self-host,
  demo gating, rollback.
- `SECURITY.md` — controls inventory, threat model, audit results, secure
  data-handling standards (retention, encryption, tenant isolation, logging).
- `UX_ACCESSIBILITY.md` — UX/a11y review and implemented improvements.
- `TESTING.md` — test inventory, how to run, what each layer proves.

`README.md` and `docs/EXPERT_PLAN.md` link to these.

---

## 5. Workstream W14 — UX & accessibility

**Reviewed:** navigation/sidebar, forms, custom controls, canvases, motion,
async status feedback, colour contrast, keyboard paths.

**Implemented**
- Skip-to-content link and a `<main id="main">` landmark in the app shell.
- `aria-current` on the active navigation item; labelled icon-only controls.
- Live regions for async/status text where the UI mutates results.
- `prefers-reduced-motion` respected by the animated layers (already present;
  verified and documented).
- Honest labels in reports (see W17) — a trust/UX issue as much as a data one.

**Documented gaps** (tracked in `UX_ACCESSIBILITY.md`): third-party canvas
content is decorative and `aria-hidden`; complex 3D scenes expose text
summaries rather than full keyboard equivalents.

---

## 6. Workstream W15 — Automated testing

**Layers**
1. Unit/contract tests per workspace (`apps/api`, `apps/workers`,
   `apps/web`, `apps/graph-service`, `packages/mcp-servers`).
2. Static web contract tests (source assertions for pinned UI behaviour).
3. Production-built E2E: spawns built API + Next servers with
   `NODE_ENV=production`, asserts demo gating, auth/TOTP, firmware upload,
   pipeline artifacts, dynamic attack honesty, headers.
4. New honesty regression suite: asserts no fabricated CVSS/EPSS/zero-day
   claims and correct CVE→component mappings.

**New tests added**
- `apps/api/tests/honesty_labels.test.ts` — advisory mapping/CVSS provenance,
  precedent `confirmedZeroDay:false`, hunt candidate scoring model, dossier
  summary semantics, CVSS fallbacks.
- `apps/web/tests/honesty_a11y.test.mjs` — report labels keyed on `matchKind`,
  no client-side `confirmedZeroDay` fabrication, skip link/main landmark.
- E2E additions: hunt response honesty assertions in the built-server suite.

**Verification gates:** typecheck → build → workspace tests → E2E → audit.

---

## 7. Workstream W16 — This plan, executed step by step

Sequence actually followed:
1. Read-only audit of security, architecture and trust surfaces (subagents
   were unavailable due to quota; the audit was completed inline).
2. Wrote this plan.
3. Implemented W17 honesty fixes (highest risk first), then W12/W11 fixes.
4. Implemented W14 improvements.
5. Added W15 tests alongside each fix.
6. Wrote W13 documentation.
7. Ran all gates, fixed regressions, committed and pushed.

Each step is independently revertible; the honesty fixes are isolated to the
correlation/scoring layer so they cannot silently change detection coverage.

---

## 8. Workstream W17 — Legitimacy, trust & secure data handling

**Principle:** the product may say "observed", "matched", "estimated" or
"not found online". It may not say "confirmed zero-day" unless independent
evidence actually established that on the target.

**Findings & fixes**
| # | Finding | Fix |
|---|---------|-----|
| T1 | Three SBOM advisories mapped real CVEs to the wrong components; one described Rapid Reset as a curl parser bug. | Replaced with verified NVD records and exact ranges: curl `CVE-2023-38545` (<8.4.0, 8.8), Dropbear `CVE-2018-15599` (≤2018.76, 5.0 v2), mbedTLS `CVE-2020-16150` (<2.24.0, 5.5), Mosquitto `CVE-2018-12546` (1.0–1.5.5, 6.5). Remaining four re-verified with real NVD v3.1 scores (OpenSSL 7.4, BusyBox 8.8, dnsmasq 3.7). |
| T2 | SBOM-match CVSS was synthesised from EPSS (`6.5 + epss*3.3`) — an invalid scale conversion presented as CVSS. | Replaced with the real published NVD base score (`cvssBasis: 'published-nvd'`); 0 when no score is known, never a fabricated number. |
| T3 | CWE-precedent matches set `confirmedZeroDay: true` from a string-pattern match. | Now `confirmedZeroDay: false`, `zeroDayClassCandidate: true`, `cvssBasis: 'class-estimate'`, with summaries stating the precedent is a public class reference, not a target confirmation. |
| T4 | Hunt candidates carried hand-tuned `cvssV4` and invented `epss` values; confidence was hard-coded `Confirmed`. | Confidence is computed by the canonical `confidenceOf(engines)` rule; CVSS is a documented severity-class estimate (`cvssBasis`); EPSS is `null` with a note that EPSS only applies to published CVEs. A `scoringModel` block explains every number in the response. |
| T5 | Device-test CVSS fallbacks invented scores. | Fallbacks are `0`; `metrics.cvssBasis` records whether a score came from a published advisory, a class estimate, or nothing. |
| T6 | Reports UI labelled precedent matches "ZERO-DAY PRECEDENT" and counted confirmed findings as "Zero-Days". | Badges key off `matchKind` ("CWE CLASS PRECEDENT — ESTIMATE" / "N-DAY SBOM — PUBLISHED CVE"); KPIs are "Confirmed findings" and "CVE correlations". |
| T7 | Client-side sandbox simulator recorded `confirmedZeroDay: severity === 'critical'`. | Always `false`; the simulator records fixture outcomes and class precedents, never a confirmed zero-day. |
| T8 | Manual-command example payload showed `"confirmedZeroDay":true`. | Example corrected to `false` with a class-precedent `matchKind`. |

**Secure data-handling standards (implemented/documented)**
- Tenant isolation on every store read/write; IDs alone are never authorization.
- Access tokens memory-only; refresh tokens sealed, HttpOnly, SameSite, rotated
  with reuse detection; attestation ids are scope-only and documented as such.
- Firmware blobs encrypted at rest when `FIRMWARE_ENC_KEY` is set; the API
  reports the truth when it is not.
- Secrets never logged; audit chain is keyed and verifiable.
- Retention caps on in-memory registries (events 300/org, metrics 20/org,
  proxy buckets 2048, presence 45 s TTL).
- No fabricated telemetry; estimates carry a basis and a disclaimer.

**Verification:** `honesty_labels` API suite, web honesty suite, E2E honesty
assertions, and a source-level sweep for `confirmedZeroDay: true` literals.

---

## 9. Verification gates & evidence

| Gate | Command | Result (final run) |
|------|---------|--------------------|
| Types | `npm run typecheck` | clean |
| Build | `npm run build:workspaces` | clean (workers, graph-service, mcp-servers, API, Next.js 29 routes) |
| Unit/contract | `npm run test:workspaces` | web 47, workers 74, graph-service 5, mcp-servers 8, API 133 — all green |
| Production E2E | `npm run test:e2e` (after build) | 3/3 green, including hunt/pentest/manual-test/dossier honesty assertions |
| Dependency audit | `npm run audit:prod` | found 0 vulnerabilities |

Results of the final run are recorded in `docs/EXPERT_PLAN.md` §Verification
and in the commit message.

All technical documentation delivered in `docs/`: `ARCHITECTURE.md`, `API.md`,
`DEPLOYMENT.md`, `SECURITY.md`, `UX_ACCESSIBILITY.md`, `TESTING.md`, linked
from `README.md` and `docs/EXPERT_PLAN.md`. Pre-existing web contract tests were
kept unchanged; only `apps/api/tests/dynamic_attack_engine.test.ts` among
pre-existing API tests was updated for the honest class-precedent model.

A subsequent deep review and hardening pass is documented in
[`DEEP_ANALYSIS_PLAN.md`](./DEEP_ANALYSIS_PLAN.md) (atomic token consumption,
SSO state expiry, CVE partial-outage semantics, paginated audit chain,
cross-tenant reference validation, omitted-input honesty, SIEM stream org
scoping, and generic error responses). It added
`apps/api/tests/deep_hardening.test.ts` without modifying any pre-existing web
or API test file.

## 10. Risk & rollback

- Honesty changes touch only correlation/scoring/display; detection coverage
  is unchanged. Rollback = revert the commit; no migrations are required.
- Documentation-only changes are inert.
- E2E requires production builds; `test:e2e:full` builds first.
