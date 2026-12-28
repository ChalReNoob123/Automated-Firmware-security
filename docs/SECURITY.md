# SentinelForge Security Audit & Threat Model

This document records the security audit performed for requirements 10–17,
the controls implemented in the codebase, the issues found and fixed, and the
residual risks that are accepted or operational. It complements the historical
project policy in [`../SECURITY.md`](../SECURITY.md).

No claim here is stronger than what the repository's automated tests and code
verify. Where a control depends on deployment configuration, that dependency is
stated explicitly.

## 1. Scope & Method

Reviewed surfaces:

- **API edge:** `apps/api/src/app.ts`, `middleware/security.ts`,
  `middleware/rbac.ts`, `sanitize.ts`, rate limiters, body/cookie parsing,
  error handling.
- **Auth & account:** `routes/auth.ts`, `auth.ts`, `store.ts` (refresh rotation,
  cookie sealing, TOTP/recovery codes, lockout, invites, RBAC, OAuth/SSO state
  signing).
- **Tenant isolation:** store/db queries for devices, attestations, firmware,
  findings, emulator sessions, pipeline runs, ops events, dossiers, presence.
- **Data protection:** `firmwareCrypto.ts` (AES-256-GCM at rest),
  `packages/db/schema.sql` + migrations 002–014, audit/SIEM hash chain.
- **Web tier:** `apps/web/next.config.js` headers/CSP/caching, reverse proxy
  `app/api/proxy/[...path]/route.ts`, auth token/cookie handling in the client.
- **Real-time:** `apps/api/src/ws.ts` upgrade/auth/origin limits and frame
  validation.
- **Integrity of security claims:** `services/deviceAssurance.ts`,
  `routes/securityOps.ts`, `routes/emulator.ts`, `routes/copilot.ts`, dynamic
  attack/posture engines, reports UI (`Reports.tsx`, `AttackRunner.tsx`,
  `FindingDetail.tsx`, `manualCommands.ts`, `AndroidLab.tsx`).
- **Infrastructure helpers:** load balancer, self-scanner, watchdog, proxy
  rate-limit buckets, presence TTL.

Method: manual code review of the files above plus the existing security test
suites and the new honesty regression tests. Subagents were unavailable due to
provider quota, so the review was completed inline.

## 2. Threat Model & Trust Boundaries

| Boundary | Assets | Primary controls |
|---|---|---|
| Internet/browser → Web (Next.js) | session cookie, tokens | CSP/HSTS/frame deny, `HttpOnly` sealed refresh cookie, access token held only in memory, same-origin mutation checks |
| Browser/client → API (Express) | org data, firmware, findings | JWT verification, RBAC, org-scoped queries, attestation gate on active operations, rate limits, input validation, smuggling/traversal guards |
| Web proxy → API | API traffic | allowlisted path/methods, origin pinning, header stripping, Smuggling rejection, body/size/time bounds, per-IP limit |
| API → PostgreSQL | durable tenant data, audit chain, encrypted blobs | parameterized SQL, tenant filters on every read/write, TLS for non-local DB, AES-256-GCM blob sealing when key is configured, keyed hash chain |
| API → Workers | untrusted firmware bytes | bounded scanning/unpacking, no shell interpolation of user strings, opt-in QEMU/native unpack, path sanitization |
| API → external intel | CVE/EPSS data | outbound-only lookups with timeouts; no fabricated results when offline |
| WebSocket clients | SIEM alerts, presence | token + revocation check, origin allowlist, role/org filtering, client/frame/buffer caps, heartbeat |
| Host probe (`/v1/system`) | host PnP device list | authenticated users only; intentionally not attestation-gated (documented below) |

## 3. Controls Implemented / Verified

### Authentication & session management
- Access tokens: JWT HS256, short expiry (15 min), verified issuer/audience;
  revocation denylist checked for access tokens and WebSocket upgrades.
- Refresh tokens: 7 days (30 with "remember me"), rotated on use, stored as
  hashed/sealed records. Rotation is an **atomic consume** (`consumeRefresh`:
  conditional `UPDATE ... WHERE revoked=FALSE AND expires_at > now RETURNING`
  in PostgreSQL, synchronous check-and-set in memory), so concurrent requests
  carrying one cookie can mint at most one token pair. Replay of a rotated
  token (`reason = 'rotated'`) triggers reuse detection, revokes the token
  family, and writes a `refresh_reuse_detected` audit event. Explicitly
  revoked sessions (`reason = 'revoked'`) fail quietly without killing other
  devices.
- Refresh cookie is AES-256-GCM sealed (`sealRefreshCookie`), `HttpOnly`,
  `SameSite`, `Secure` in HTTPS environments (`COOKIE_SECURE` override).
- TOTP 2FA required for new logins; recovery codes are single-use and stored
  only as SHA-256 hashes of normalized codes; re-enrollment generates fresh
  recovery codes.
- Account lockout after repeated failed logins (`failed_attempts`,
  `locked_until`) plus per-IP and per-identifier login limiters.
- OAuth/SSO state is HMAC-signed and single-use via atomic consumption
  (`consumeOneTimeToken` / `INSERT ... ON CONFLICT DO NOTHING`), so concurrent
  callbacks cannot redeem the same state twice. SAML RelayState embeds its
  issue time (`<issuedAt>.<random>.<hmac>`), expires after 10 minutes, bounds
  the replay map without clearing live entries, and persists consumed nonces.
  Secrets compare with `timingSafeEqual` where applicable. Invites restrict
  roles to `Admin/Analyst/Viewer/Auditor` (Owner is signup-only).
- Password policy requires length ≥10 and upper/lower/digit/special classes;
  change-password requires current password and resets lockout counters.
- No tokens or secrets are persisted in browser localStorage in the web client
  (access token is memory-only; refresh via sealed cookie).

### Authorization & tenant isolation
- Five-role RBAC matrix in `middleware/rbac.ts` with explicit named permissions
  (`read:all`, `write:all`, `manage:users`, `attest:sign`, `scan:run`,
  `read:audit`, `triage:write`); Owner is the only `*` role.
- Every store read/write is scoped by `org_id`; IDs alone are never
  authorization. Emulator sessions and pipeline runs carry mandatory `org_id`
  (migration 004). Optional cross-references on hunt, device-test, and
  dynamic-run payloads (`deviceId`, `firmwareId`, `sessionId`) are validated
  against the caller's org and rejected with 404 before any write.
- Attestation gate (`requireAttestation` after `requireAuth` + permission) is
  enforced on firmware upload, pipeline runs, emulator actions, patch
  verification, network audit, pentest, zero-day hunt, and dynamic attack runs.
  Attestations are org-scoped and scope-limited.
- The `requireAuth` order-before-`requireAttestation` invariant is documented
  and tested (authz tests + route tests).

### Input, edge & browser protections
- Helmet plus explicit CSP (`default-src 'self'`, `object-src 'none'`,
  `frame-ancestors 'none'`, etc.), `Referrer-Policy`, `Permissions-Policy`,
  `Cross-Origin-Resource-Policy`, `Origin-Agent-Cluster`, `no-store` API cache.
- Web tier sets CSP, HSTS, `X-Frame-Options: DENY`, `nosniff`,
  `Permissions-Policy` (USB/Bluetooth allowed only for self; mic/camera/geo
  denied), referrer policy.
- URL/path traversal, encoded traversal, SSRF metadata probes
  (`169.254.169.254`), header-override probes, malformed Host headers,
  `TRACE`/`TRACK`/`CONNECT`, overlong URIs, and CL+TE smuggling are rejected at
  the API edge; malformed percent-encoding is rejected after up to two decode
  passes.
- Non-empty mutations require `application/json` except raw firmware upload.
- Prototype-pollution keys and nesting depth >16 are rejected for JSON bodies.
- Zod schemas validate and bound input shapes/lengths on all routes reviewed;
  user-controlled strings pass through `sanitizeText`/`sanitizeMultiline` where
  stored/displayed.
- Reverse proxy rejects cross-site mutating requests, non-allowlisted methods,
  forbidden paths/probes, non-matching upstream origin, and body >16 MB /
  response >32 MB; strips hop-by-hop/forwarding headers; enforces 25 s timeout
  and per-IP rate limit.
- WebSocket: origin allowlist, token + revocation validation, max 250 clients,
  8 KB frames, 512 KB send buffer, 30 s heartbeat with dead-client reaping,
  server-side clamping of cursor coordinates and string fields, org-scoped
  event delivery, audit events only to roles with audit visibility.
- Live SIEM SSE (`/v1/ops/siem/live`) delivers only events whose `orgId` is
  non-null and equal to the caller's org (`siemRecordVisibleToOrg`); org-less
  events (e.g. unauthenticated login failures) are never broadcast to tenants.
- Client-facing error bodies for internal failures are generic; validation and
  worker-reason messages are preserved where they are intentional user input.

### Availability & data protection
- Tiered rate limits: global, auth (60/15 min prod), session, login, Copilot
  (30/min), analysis/ops (100/min), system probes (20/min prod), mutations
  (100/min prod), and proxy limit (120/min prod) with bounded bucket map.
- In-memory state is capped/TTL'd (SIEM events, metrics, presence 45 s, rooms
  deleted when empty, proxy buckets capped at 2048).
- Firmware blobs are sealed with AES-256-GCM (`SFENC1 || iv || tag ||
  ciphertext`, random 12-byte IV per upload) when `FIRMWARE_ENC_KEY` is a valid
  32-byte key. When no key is configured the blob is stored plaintext and the
  API/UI report `encryptedAtRest: false` rather than claiming encryption.
- Audit/SIEM events are hash-chained with a key derived from
  `SIEM_CHAIN_SECRET` (or fallback); migration 014 removes FK cascade effects so
  deleting users/orgs cannot invalidate historical chain links. PostgreSQL
  verification keyset-paginates the entire chain in 1000-row batches
  (`verifySiemRowBatches`) and carries the previous batch tail hash across page
  boundaries, so entries after row 2000 are verified too (3 s verdict cache).
- `/ready` reports persistence mode honestly and fails fast when DB health
  probes fail.

### Production gating
- Demo graph, radar, and findings endpoints, pipeline `profile: 'demo'`, and
  the Copilot demo graph are disabled in production unless
  `ALLOW_DEMO_ROUTES=1`. Production responses are `404`/honest "no graph
  attached" rather than demo data.

## 4. Audit Findings & Resolutions

### 4.1 Trust/legitimacy issues fixed (requirements 10 & 17)

These were the highest-impact findings in this pass: the product presented
heuristic/class correlations as measured facts. They are integrity and
secure-data-handling defects as much as reporting bugs.

| # | Finding | Resolution |
|---|---|---|
| T1 | Four SBOM advisories mapped CVEs to the wrong components or described the wrong vulnerability type; one described HTTP/2 Rapid Reset as a curl parser bug. | Replaced with verified NVD records and exact affected ranges (OpenSSL `CVE-2023-0286` 7.4, BusyBox `CVE-2022-28391` 8.8, dnsmasq `CVE-2020-25684` 3.7, curl `CVE-2023-38545` 8.8, Dropbear `CVE-2018-15599` 5.0 v2, mbedTLS `CVE-2020-16150` 5.5, Mosquitto `CVE-2018-12546` 6.5); wrong entries removed; version ranges fixed; regression-tested for both vulnerable and fixed versions. |
| T2 | SBOM-match CVSS was synthesized from EPSS (`6.5 + epss*3.3`), an invalid scale conversion shown as CVSS. | Uses real published NVD base scores with `cvssBasis: 'published-nvd'` and `cvssVersion`; no fabricated score. |
| T3 | CWE precedent matches set `confirmedZeroDay: true` from a string pattern. | Now `confirmedZeroDay: false`, `zeroDayClassCandidate: true`, `cvssBasis: 'class-estimate'`; wording explicitly states it is a class reference only. |
| T4 | Hunt candidates had invented EPSS and hand-tuned `cvssV4`, and confidence was hard-coded `Confirmed`. | Confidence uses canonical `confidenceOf(engines)`; CVSS is a labeled `severity-class-estimate`; `epss: null` with note; response includes `scoringModel` and `disclaimer`. |
| T5 | Device-test / pentest / emulator / dynamic-run / Copilot CVSS fallbacks invented values. | Fallbacks are `0` with explicit `metrics.cvssBasis` (`none`, `published-nvd`, `class-estimate`, or mixed). |
| T6 | Reports UI labeled precedents "ZERO-DAY PRECEDENT" and counted confirmed findings as zero-days. | Badges key on `matchKind`; KPIs are confirmed findings and CVE correlations; estimates are marked `(class est.)` in UI, CSV, print, HTML. |
| T7 | Client-side sandbox recorder wrote `confirmedZeroDay: severity === 'critical'`. | Always `false`; verdicts describe fixture reproduction only. |
| T8 | Manual command example showed `"confirmedZeroDay":true`. | Corrected to `false` with class-precedent `matchKind`. |

Dossier summary semantics were corrected accordingly: `confirmedZeroDays`
counts only `confirmedZeroDay === true` (normally 0), while new
`confirmedFindings` and `zeroDayClassCandidates` expose the other two counts.

### 4.2 Other fixes in this pass
- **Architecture/retention:** empty org rooms were retained indefinitely in the
  in-memory `spatialRooms` map; the GET presence path now deletes empty rooms,
  and the map is cleared when presence expires/removes.
- **Build/type correctness:** `cveIndex.existsOnInternet` type was widened to
  match the verifier's nullable result so the production TypeScript build
  passes.
- **UX/accessibility:** added `<main id="sf-main-content" tabIndex={-1}>`
  landmark matching the existing skip link.

### 4.3 Deep analysis hardening pass

A second review after the requirements 10–17 work found and fixed the
following; full detail, design notes, and tests are in
[`DEEP_ANALYSIS_PLAN.md`](./DEEP_ANALYSIS_PLAN.md).

| # | Severity | Finding | Resolution |
|---|---|---|---|
| D1 | High | Refresh rotation was non-atomic (find-then-revoke race could mint two token pairs). | Atomic `consumeRefresh` in both stores; `/refresh` rewritten around consume-first and replay classification. |
| D2 | High | OAuth state single-use check/revoke was racy under concurrent callbacks. | Atomic `consumeOneTimeToken` (`ON CONFLICT DO NOTHING`) used for OAuth state and SSO nonces. |
| D3 | Medium | SSO RelayState nonces never expired and the replay map could be `.clear()`ed under load, reviving live nonces. | Timestamped HMAC state with 10-minute TTL + skew, prune-only bounded replay map, durable single-use key, last-dot state parsing. |
| D4 | Medium | Partial registry outage/malformed payload could produce and cache `existsOnInternet: false`. | Any transient/malformed registry returns uncached `existsOnInternet: null`; absence requires definitive answers across registries. |
| D5 | Medium | PostgreSQL audit verification stopped at 2000 rows, missing later tampering. | Keyset-paginated `verifySiemRowBatches` with cross-batch `prev_hash` linkage. |
| D6 | Medium | Optional hunt/device-test/dynamic-run references were not checked against caller org. | Org-membership validation with 404 before side effects. |
| D7 | Medium | Zero-day hunt substituted fabricated default ports/TLS/Secure Boot when inputs were omitted and printed them as reported. | Only reported inputs are evaluated; omitted fields are listed as not reported/not assumed. |
| D8 | Low/Medium | Dynamic-run endpoint audit silently used assumed defaults. | Empirical step carries `inputBasis=reported` or `reported+assumed-test-default(...)`. |
| D9 | Medium | `/siem/live` broadcast org-less events to every tenant stream. | Strict non-null matching-org filter (`siemRecordVisibleToOrg`). |
| D10 | Low/Medium | Internal error details leaked in generic 401/500/OAuth/poll failure responses (CWE-209). | Generic client messages; pinned provider `access_denied` redirect and validation messages unchanged. |

### 4.4 Verified negative results (no change required)
- The prior-round controls for auth/session/cookie sealing, RBAC/tenant scoping,
  CSRF/origin checks, proxy guards, WAF/smuggling guards, rate limits,
  WebSocket caps/validation, firmware AES-GCM sealing, and audit hash chain were
  reviewed and found implemented and covered by tests
  (`apps/api/tests/advanced_security.test.ts`, `authz.test.ts`,
  `account.test.ts`, `oauth_copilot.test.ts`, `api.test.ts`, and web contract
  tests).
- No unauthenticated access to tenant data or permission bypass was found in
  the reviewed routes. This is an audit statement about the reviewed code, not
  a guarantee against unknown defects.

## 5. Residual Risks & Operational Requirements

| Risk | Severity if misconfigured | Required/mitigating action |
|---|---|---|
| Dev fallback JWT secrets (`dev-*`) used in production | Critical | Always set strong random `JWT_SECRET` and `JWT_REFRESH_SECRET` (32+ bytes) in production. `host-24x7.mjs` generates local random secrets; production env must be set explicitly. |
| `DATABASE_URL` unset in production | High | The API silently falls back to an in-memory store. Production must set `DATABASE_URL` and monitor `/ready` (`"persistence":"postgres"`). |
| `FIRMWARE_ENC_KEY` unset | Medium/High | Firmware bytes stored plaintext. Set a 32-byte key; the API honestly reports `encryptedAtRest:false` otherwise. Rotating the key requires retaining the old key or re-encrypting blobs. |
| `SIEM_CHAIN_SECRET` unset | Medium | Falls back to a dev-derived key; set a stable long-lived secret in production. Rotating it invalidates verification of older chain segments. |
| Host hardware probe endpoints (`/v1/system/usb-devices`, `/connected-devices`) require only authentication, not attestation | Low/Medium | Intentional: they enumerate the API host's own PnP devices, not a tenant target, and are read-only. They are rate limited (20/min production). If deploying in an environment where the host device list is sensitive, restrict network access or add an attestation/feature flag in a future change. Documented so operators can decide. |
| Web proxy production fallback `https://sentinelforge-api.vercel.app` | Low | Intentional default for the project's Vercel deployment; set `INTERNAL_API_URL`/`NEXT_PUBLIC_API_URL` for any other environment. |
| Hardcoded trusted Vercel origins in `isTrustedOrigin` | Low | `sentinelforge-bice.vercel.app` and the project-origin regex support the hosted deployment. For forks, remove these or ensure they cannot be attacker-controlled; `ALLOWED_ORIGINS` controls everything else. |
| In-process rate-limit counters / load-balancer node state per replica | Low | Multi-replica deployments should also rate limit at ingress; the LB status view is per replica. WebSockets require a long-lived process (not serverless). |
| `SIEM_CHAIN_SECRET`-keyed chain is not externally anchored | Low | The chain detects tampering within the DB; for stronger guarantees, periodically export/notarize chain heads to append-only external storage. |
| External lookups (NVD/CIRCL/MITRE/EPSS/LLM/OAuth) | Low | Offline or rate-limited external APIs degrade gracefully; tests run without network assumptions. No fallback fabricates data. |
| No dependency scanner execution in this audit | Low | `npm run audit:prod` is part of the verification gate; run it in CI and on dependency changes. |

## 6. Secure Data-Handling Standards

- **Data minimization:** only what the API needs is accepted (bounded zod
  schemas); firmware bytes are stored separately from metadata so lists do not
  transfer blobs; errors never include stack traces or secrets.
- **Tenant isolation:** all org data queries are scoped by `org_id`; dossier,
  fleet, findings, firmware, devices, emulator and pipeline routes filter by
  caller org; tests assert cross-org denial where applicable.
- **Credentials:** passwords hashed with bcrypt (`bcryptjs`); refresh tokens
  stored hashed/sealed; recovery codes hashed; OAuth/SSO state HMAC-signed;
  secrets never logged (request logs include only method/path/status/latency
  and request id).
- **In transit / at rest:** HTTPS + HSTS in production; DB TLS enforced for
  non-local hosts; AES-256-GCM for firmware blobs when keyed; refresh cookie
  encrypted; audit chain keyed.
- **Retention/resource bounds:** SIEM events per org, pipeline metric samples,
  rate-limit maps, proxy buckets (2048), presence TTL (45 s), empty presence
  rooms removed, WebSocket client/frame/buffer caps.
- **Logging/audit:** auth events, security blocks, role changes, and SIEM
  events are recorded with hash chaining; `GET /v1/ops/audit/verify` checks the
  chain. Audit visibility is restricted to `read:audit` roles.
- **No fabricated telemetry:** every score/CVE/EPSS/risk statement carries
  provenance or is explicitly labeled an estimate; `confirmedZeroDay` is never
  set by correlation alone.

## 7. Verification

Security-relevant automated coverage:

- API: `advanced_security.test.ts` (edge guards, MIME, origin, rate limits,
  header/CSP, audit chain), `authz.test.ts` (RBAC/attestation ordering),
  `account.test.ts` (lockout, recovery codes, sessions, role changes),
  `oauth_copilot.test.ts` (OAuth/SSO and Copilot gating),
  `honesty_labels.test.ts` (provenance and no fabricated scores),
  `deep_hardening.test.ts` (atomic refresh/one-time consumption, SSO state
  expiry, CVE partial-outage handling, cross-tenant reference rejection,
  omitted-input honesty, SIEM org scoping, paginated audit chain, generic
  errors), and `api.test.ts` / `cve_verify.test.ts` / `postgres.test.ts`
  (routes, live verification handling, persistence).
- Web: `hydration.test.mjs`, `perf_help_ui.test.mjs`,
  `attacks_reports_copilot.test.mjs`, `honesty_a11y.test.mjs` (source
  contracts for labels, skip link/main landmark, no client-side zero-day
  fabrication).
- E2E: `apps/e2e/tests/e2e.test.mjs` runs against production builds and asserts
  demo-route gating, Node-style 2FA flow, dynamic attack/hunt/pentest/dossier
  honesty fields, and security headers on web responses.

See [`TESTING.md`](./TESTING.md) for commands and full inventory.
