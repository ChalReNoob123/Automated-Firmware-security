# Deep Analysis & Hardening Plan

**Status:** Complete (Dec 28, 2026)  
**Scope:** whole repository after the requirements 10–17 honesty work —
`apps/api` routes/middleware/store/db/intel/services, worker stages, shared
packages, web dangerous sinks/tests, and the pinned API/web/E2E contracts.  
**Companion documents:** [`SECURITY.md`](./SECURITY.md),
[`API.md`](./API.md), [`TESTING.md`](./TESTING.md),
[`PROFESSIONAL_PLAN.md`](./PROFESSIONAL_PLAN.md).

This pass performed a second, adversarial review of the backend and its
security boundaries, then fixed every confirmed defect with regression tests.
No evidence, CVE, CVSS, EPSS, or telemetry value is fabricated; all pre-existing
web contract tests and pinned API contracts remain unchanged.

## 1. Method & Constraints

- Manual review of every API route, middleware, store operation, database
  verification path, CVE verifier, dynamic attack engine, and worker execution
  boundary (`execFile`/`spawn` argument arrays, no shell interpolation).
- Checked web sinks (`innerHTML`, regex `exec`) and cross-tenant references.
- Confirmed each fix against pinned tests before editing:
  - pre-existing `apps/web/tests/*.test.mjs` remain byte-unchanged (pinned
    `Reports.tsx` / `AttackRunner.tsx` tokens preserved);
  - only `apps/api/tests/dynamic_attack_engine.test.ts` was modified in the
    earlier honesty pass; no pre-existing API test was modified here;
  - `/cve/verify` VITEST synthetic override in `securityOps.ts` untouched;
  - demo endpoints, demo pipeline profile, and Copilot demo graph remain gated
    in production unless `ALLOW_DEMO_ROUTES=1`;
  - authentication/authorization semantics and honesty labels remain intact.

## 2. Findings & Resolutions

| # | Severity | Finding | Resolution | Regression coverage |
|---|---|---|---|---|
| D1 | High | Refresh rotation used a non-atomic find-then-revoke. Two concurrent requests carrying one refresh cookie could both pass the check and mint token pairs; the memory store had the same race. | Added `consumeRefresh(jti, now)` in `store.ts`: a single conditional `UPDATE ... WHERE revoked=FALSE AND expires_at > $2 RETURNING ...` in PostgreSQL and a synchronous check-and-set in memory. `/v1/auth/refresh` now consumes first and classifies only losers: rotated replay kills the token family + audits `refresh_reuse_detected`; owner-revoked replay audits `refresh_revoked_replay`; unknown/expired is `Invalid refresh token`. | `deep_hardening.test.ts`: direct `Promise.all([consumeRefresh])` yields exactly one winner; two concurrent `/v1/auth/refresh` calls with one cookie return `[200, 401]`. |
| D2 | High | OAuth CSRF state single-use was `isAccessRevoked` followed by `revokeAccess` — two concurrent callbacks could both observe an unused state. | Added `consumeOneTimeToken(jti, expiresAtMs)` (`INSERT ... ON CONFLICT (jti) DO NOTHING RETURNING jti`, bounded memory set with expiry pruning). `consumeOAuthState` and SSO nonce consumption now use it. | `deep_hardening.test.ts` eight-way concurrent token consumption yields exactly one `true`. |
| D3 | Medium | SAML RelayState nonces had no expiry. A flood could hit the replay-map cleanup path that called `.clear()`, making previously consumed live states replayable; nonce parsing split on `.` unsafely. | State is now HMAC-signed over `<issuedAt>.<random>:<entityId>` with a 10-minute TTL and 30 s future skew allowance. Replay entries expire by `issuedAt + TTL`; cleanup prunes expired entries and evicts only oldest entries above 4096 (safe because every state also expires cryptographically) without clearing live entries. Parsing splits on the last dot. Nonce single-use is also persisted through `consumeOneTimeToken`. | `deep_hardening.test.ts`: validly HMAC-signed but 11-minute-old state returns 401; fresh state works once and replay returns 401; existing `security_boundaries_r2.test.ts` and `ops.test.ts` SSO flows stay green. |
| D4 | Medium | The online CVE verifier could declare a CVE non-existent and negatively cache it for 6 h when one registry returned zero/empty and another registry failed, throttled, or returned a malformed payload. | `verifyCveOnline` tracks `sawTransientError` for network failures, non-ok/non-404 statuses, and unusable payloads. If any registry was indeterminate it returns an uncached `existsOnInternet: null` / `source: 'offline-fallback'` with the failing reason. `existsOnInternet: false` (and the 6 h negative cache) requires all registries to give a definitive not-found answer. | `deep_hardening.test.ts`: NVD empty + MITRE 404 + CIRCL 503 returns `null` and is not negative-cached (a later healthy lookup returns `true`); malformed NVD JSON also returns `null`. Pinned `cve_verify.test.ts` 3-call/negative-cache and all-throw cases still pass. |
| D5 | Medium | PostgreSQL audit-chain verification selected only the first 2000 rows (`ORDER BY seq ASC LIMIT 2000`), so tampering after row 2000 went undetected. | Extracted exported `verifySiemRowBatches(fetchBatch, limit)` with keyset pagination (`WHERE seq > $1 ORDER BY seq ASC LIMIT $2`). The previous batch tail `entryHash` is carried forward and checked against each next batch's `prevHash`. The 3 s verdict cache and in-memory fallback are preserved. | `deep_hardening.test.ts`: 2300-row chain verifies intact in 3 pages; rewriting row 2100 reports `brokenAtSeq: 2100`; a self-consistent rewritten row 1001 with a wrong cross-page `prevHash` reports `brokenAtSeq: 1001`. `postgres.test.ts` audit verification remains green. |
| D6 | Medium | Optional cross-references were not confirmed to belong to the caller's org: hunt `firmwareId`, device-test `firmwareId`/`sessionId`, and dynamic-run `deviceId`/`firmwareId`. A caller could probe or attach another tenant's identifiers (or bogus ids) to their own records. | Routes now validate supplied references against `listFirmware(u.org)`, `listDevices(u.org)`, and `getSessionDoc(u.org, sessionId)` and return 404 (`firmware/device/emulator session not found in your org`) before any side effect. | `deep_hardening.test.ts` exercises all six cross-org/bogus cases. |
| D7 | Medium | The zero-day hunt fabricated omitted posture inputs (`ports` defaults, `TLSv1.3`, `secureBoot=true`) and printed them back as "Reported inputs", violating the honesty constraint. | Omitted inputs are not assumed: `ports` defaults to `[]`, `tlsVersion`/`secureBootEnabled` stay undefined, so endpoint checks run only for reported values. Evidence lists reported values plus `(not reported, not assumed: ...)` when inputs are absent. Existing callers/tests that send explicit inputs are unchanged. | `deep_hardening.test.ts`: omitted hunt has no fabricated port/TLS/Secure Boot evidence or checks; explicit inputs still appear in evidence. `honesty_labels.test.ts` and E2E green. |
| D8 | Low/Medium | Dynamic attack run's endpoint-audit empirical step silently used test defaults when inputs were omitted. | Added an explicit `inputBasis=reported` or `inputBasis=reported+assumed-test-default(openPorts,...)` field on the `[endpoint-audit]` step while keeping pinned substrings (`[endpoint-audit]`, `failedChecks=`). | `dynamic_attack_engine.test.ts` and E2E remain green; omitted inputs are now labeled. |
| D9 | Medium | The SSE `/siem/live` stream forwarded records with `orgId: null` (e.g. unauthenticated login failures) to every tenant's stream because the filter only rejected a mismatch when `orgId` was truthy. | Exported `siemRecordVisibleToOrg(rec, orgId)` and required `orgId !== null && orgId === callerOrg`; the listener uses the same helper. | `deep_hardening.test.ts` asserts null/foreign orgs are hidden and the caller's org is visible. Existing RBAC stream test remains green. |
| D10 | Low/Medium | Internal error messages (CWE-209) were returned directly on invalid access tokens, Copilot 500s, NVD ingest parse failures, and Google/OAuth failure branches. | Client responses are now generic (`Unauthorized`, `Copilot request failed`, `Automation failed`, `NVD parse failed`, `Google sign-in verification failed`, `OAuth sign-in verification failed` / `reason=oauth_exchange_failed`). The pinned OAuth `reason=access_denied` provider-error redirect and validation/worker messages were left unchanged. | `advanced_security.test.ts` (pinned generic-error assertions) and `deep_hardening.test.ts` invalid bearer + malformed Google credential checks. |

No further high-severity defects were found in the reviewed worker execution
paths (argument-array `execFile`/`spawn`, opt-in QEMU/native unpack), database
`audit()` transaction path, or web dangerous sinks (only a safe GIS slot reset
and regex `.exec`).

## 3. Compatibility & Contract Notes

- **Pinned VITEST CVE override:** untouched; known-year CVE lookups under
  VITEST still return `existsOnInternet: true`, `source: 'offline-fallback'`,
  `publishedScore: 8.6` as required by `copilot_enhanced.test.ts` and
  `advanced_security.test.ts`.
- **Account flows:** the atomic refresh rewrite preserves expected outcomes in
  `account.test.ts` (reuse detection kills the family, owner-revoked replay is
  quiet, sliding session lifetime computed from the consumed record).
- **Storage:** no schema migrations were required; `consumeRefresh` uses the
  existing `refresh_tokens.reason` column and `consumeOneTimeToken` uses the
  existing `revoked_access_tokens` table.
- **Honesty:** no fabricated CVEs/CVSS/EPSS/telemetry; estimates remain labeled
  with their basis.

## 4. Verification Results

Run on Dec 28, 2026 from the repository root with `DATABASE_URL` empty:

| Gate | Command | Result |
|---|---|---|
| Types | `npm run typecheck` | clean |
| Build | `npm run build:workspaces` | clean — workers, graph-service, mcp-servers, API, Next.js build (31 routes) |
| Web contract tests | part of `npm run test:workspaces` | 10 files / 51 tests pass (pre-existing files unchanged) |
| Workers tests | part of `npm run test:workspaces` | 8 files / 77 tests pass |
| Graph-service tests | part of `npm run test:workspaces` | 1 file / 5 tests pass |
| MCP server tests | part of `npm run test:workspaces` | 1 file / 8 tests pass |
| API tests | part of `npm run test:workspaces` | 18 files / 148 tests pass (including new `deep_hardening.test.ts`, 8 tests) |
| Production E2E | `npm run test:e2e` (built API + Next) | 3 / 3 pass |
| Production dependency audit | `npm run audit:prod` | 0 vulnerabilities |

Exact counts are also recorded in [`TESTING.md`](./TESTING.md).
