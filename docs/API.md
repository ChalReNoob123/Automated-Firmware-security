# SentinelForge API Reference

Base URL: `http://localhost:4001` (24/7 supervisor) or `http://localhost:4000`
(development). In production the API is the origin referenced by
`NEXT_PUBLIC_API_URL` / `INTERNAL_API_URL`.

All routes are mounted under `/v1/*` except `/health`, `/ready`, `/v1/modules`,
and the WebSocket endpoint `/v1/ops/ws`.

## 1. Conventions

### Authentication
- Send `Authorization: Bearer <accessToken>` on protected routes. Access tokens
  are short-lived JWTs (HS256, 15-minute expiry).
- Refresh/logout routes use an AES-256-GCM sealed `HttpOnly` refresh cookie set
  by `/v1/auth/login` + `/v1/auth/verify-2fa`.
- Attestation-gated routes additionally require `x-attestation-id: <uuid>`
  created via `POST /v1/attestations` for an org-owned device.

### RBAC
Roles: `Owner`, `Admin`, `Analyst`, `Viewer`, `Auditor`.

| Role | Capabilities used by routes |
|---|---|
| Owner | `*` (all) |
| Admin | read/write, `manage:users`, `attest:sign`, `scan:run`, `read:audit`, `triage:write` |
| Analyst | `read:all`, `scan:run`, `attest:sign`, `triage:write` |
| Viewer | `read:telemetry`, `read:findings` |
| Auditor | `read:all`, `read:audit` |

Read routes with only `requireAuth` are scoped to `req.user.org`.

### Request/Response Rules
- Mutating requests with a non-empty body must send `Content-Type:
  application/json` (raw `POST /v1/firmware` is the exception and accepts binary
  bytes up to 12 MB).
- JSON bodies reject prototype-pollution keys (`__proto__`, `constructor`,
  `prototype`) and excessive nesting.
- Every response includes `x-request-id`; errors are JSON `{ "error": "..." }`.
  Unexpected internal failures return generic messages (no stack traces or
  raw exception text); validation and worker-reason fields are unchanged.
- Standard status codes: `200`, `201`, `202`, `400` validation, `401` auth,
  `403` RBAC/attestation/origin, `404`, `413` oversized, `415` bad content type,
  `429` rate limited, `503` readiness failure.
- Rate limiting (per IP unless noted): global; `/v1/auth` 60/15 min in
  production (plus per-IP login limiter); `/v1/auth/refresh` and `/v1/auth/me`
  session limiter; `/v1/copilot` 30/min; `/v1/graph`, `/v1/radar`,
  `/v1/capabilities`, `/v1/ops`, `/v1/quality` 100/min; `/v1/system` 20/min in
  production; mutation surfaces (`/v1/pipeline`, `/v1/emulator`, `/v1/patch`,
  `/v1/findings`, `/v1/firmware`) 100/min in production.

### Honesty / Score Metadata Fields
Operations that emit CVE/CVSS/EPSS/risk values include provenance fields:

| Field | Meaning |
|---|---|
| `matchKind` | `sbom-direct` (published advisory matched to SBOM component version) or `cwe-precedent` (public CWE class reference, not target confirmation) |
| `confirmedZeroDay` | `true` only when independent evidence established an uncatalogued flaw on the target; automatically `false` for all correlation/precedent paths |
| `zeroDayClassCandidate` | `true` for `cwe-precedent` matches |
| `cvssBasis` | `published-nvd`, `class-estimate`, `severity-class-estimate`, `none`, or `mixed-published-and-class-estimate` |
| `cvssVersion` | `3.1` or `2.0` for published NVD scores |
| `epss` | Real EPSS where available for published CVEs; `null` for unnamed candidates |
| `scoringModel` | Hunt response block describing confidence/EPSS/CVSS derivation |
| `metrics.*Basis` | Persisted event metric provenance (e.g. `riskScoreBasis`, `epssBasis`, `confidenceBasis`, `cvssBasis`) |

## 2. Service Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/health` | none | Liveness `{ ok, service, ts }` |
| GET | `/ready` | none | DB readiness; `503` on failure; reports `persistence: postgres \| memory` |
| GET | `/v1/modules` | none | Module discovery list |

## 3. Auth & Account (`/v1/auth`)

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/signup` | none | Create org + Owner account (`orgName`, `username`, `email`, `password`) |
| POST | `/login` | none | Login by email/username + password; returns `tempToken` for TOTP step (or tokens/cookie depending on enrollment) |
| POST | `/verify-2fa` | none | Complete TOTP step (`tempToken`, `code`); issues access token + sealed refresh cookie |
| POST | `/refresh` | cookie | Atomically consume/rotate the refresh token (at most one concurrent request wins) and issue new access token; replay of a rotated token revokes the token family |
| POST | `/logout` | Bearer | Revoke current session and clear refresh cookie |
| GET | `/me` | Bearer | Current principal and org |
| GET | `/sessions` | Bearer | List active sessions |
| POST | `/sessions/revoke` | Bearer | Revoke a session by `jti` |
| POST | `/sessions/revoke-all` | Bearer | Revoke all sessions |
| POST | `/password` | Bearer | Change password (`currentPassword`, `newPassword`) |
| POST | `/totp/re-enroll` | Bearer | Start TOTP re-enrollment |
| GET | `/recovery-codes` | Bearer | Recovery code status |
| POST | `/recovery-codes` | Bearer | Regenerate single-use recovery codes (hashes stored) |
| GET | `/oauth/status` | none | Which OAuth providers are configured |
| POST | `/oauth/google/token` | none | Exchange Google credential for session |
| GET | `/oauth/:provider/start` | none | Start OAuth redirect (`google`/`github`) |
| GET | `/oauth/:provider/callback` | none | OAuth callback |
| GET | `/sso/saml` | none | SAML login metadata/redirect; returns timestamped HMAC-signed `state` valid 10 minutes |
| POST | `/sso/callback` | none | SAML/OIDC assertion callback; verifies state signature + expiry and consumes the state atomically (single use) |
| POST | `/invite` | `manage:users` | Invite teammate with role (`Admin`, `Analyst`, `Viewer`, `Auditor`) |
| POST | `/accept-invite` | none | Accept invite with password |
| GET | `/audit` | `read:audit` | Auth/security audit entries |
| GET | `/teammates` | `manage:users` | List org users |
| PATCH | `/teammates/:id` | `manage:users` | Change teammate role |
| DELETE | `/teammates/:id` | `manage:users` | Remove teammate |

## 4. Devices, Attestations, Firmware

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/v1/devices` | `scan:run` | Register device (`name`, `transport`, optional `fingerprint`) |
| GET | `/v1/devices` | Bearer | List org devices |
| POST | `/v1/attestations` | `attest:sign` | Create scoped attestation for a device (`deviceId`, `scope`, `legalBasis`, expiry) |
| GET | `/v1/firmware` | Bearer | List org firmware metadata including honest `encryptedAtRest` |
| POST | `/v1/firmware?version=&deviceId=` | `scan:run` + attestation | Upload raw firmware bytes (binary body); returns id, sha256, encryption status |

## 5. Pipeline (`/v1/pipeline`)

All routes require Bearer auth. Mutating routes require `scan:run`; `/runs`
also requires attestation.

| Method | Path | Description |
|---|---|---|
| POST | `/runs` | Queue/run analysis (`{ firmwareId, version }` or `{ profile: "demo" }` in non-production / `ALLOW_DEMO_ROUTES=1`). Returns run id and status. |
| POST | `/run` | Alternate gated pipeline entry (`requireAuth` + `scan:run` + attestation) returning `202 queued` |
| GET | `/runs/:id` | Poll run status, findings summary, metrics, engine verdicts |
| GET | `/metrics` | Org pipeline metrics (bounded retention) |

## 6. Findings & Quality

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/v1/findings` | Bearer | List org findings (query filters: confidence, firmware, etc.) |
| POST | `/v1/findings` | `triage:write` | Manually file a finding |
| GET | `/v1/findings/:id` | Bearer | Single finding detail (org-scoped) |
| DELETE | `/v1/findings/:id` | `triage:write` | Delete finding (org-scoped) |
| POST | `/v1/findings/demo` | `triage:write` | Demo findings — **404 in production unless `ALLOW_DEMO_ROUTES=1`** |
| GET | `/v1/quality` | Bearer | Quality/evidence metrics for org |

## 7. Attack Graph, Radar, Patch

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/v1/graph/build` | Bearer | Build attack graph from supplied nodes/edges/findings |
| GET | `/v1/graph/latest` | Bearer | Latest stored graph for org |
| GET | `/v1/graph/demo` | none | Demo graph — **gated in production (404)** |
| POST | `/v1/radar/check` | Bearer | Check CVE/CVSS/EPSS/SSVC for supplied items |
| POST | `/v1/radar/ingest-nvd` | Bearer | Ingest supplied NVD feed records |
| GET | `/v1/radar/demo` | none | Demo radar — **gated in production (404)** |
| POST | `/v1/radar/poll` | Bearer | Poll configured radar feeds |
| GET | `/v1/radar/feed/status` | Bearer | Feed status |
| POST | `/v1/patch/verify` | `scan:run` + attestation | Verify a patch/signature description |
| POST | `/v1/patch/verify-package` | `scan:run` + attestation | Verify update package integrity/manifest |
| POST | `/v1/patch/sign-manifest` | `scan:run` + attestation | Sign an update manifest |

## 8. Emulator (`/v1/emulator`)

All routes require Bearer auth; mutations require `scan:run` + attestation.

| Method | Path | Description |
|---|---|---|
| POST | `/sessions` | Create emulator/QEMU twin session |
| GET | `/sessions/:id` | Get session state |
| POST | `/sessions/:id/input` | Send bounded input to twin |
| POST | `/sessions/:id/snapshots` | Capture snapshot |
| POST | `/sessions/:id/replay` | Replay snapshot/inputs |
| POST | `/sessions/:id/crash` | Record/analyze crash |
| POST | `/sessions/:id/fuzz-zero-day` | Run bounded protocol fuzz stage; event carries honest `cvssBasis` |

## 9. Copilot & Capabilities

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/v1/copilot/chat` | Bearer | Ask the assistant. In production the demo graph/tool is gated; responses derive from the caller's data or give an honest "no graph attached". Rate limited 30/min. |
| POST | `/v1/copilot/automate` | Bearer | Generate a playbook from real graph/evidence (production-safe); metrics include `cvssBasis` and references are `correlated CVE references` |
| GET | `/v1/capabilities` | none | Platform capabilities/version flags |

## 10. Security Operations (`/v1/ops`)

### SIEM, Audit, Watchdog
| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/siem/stream` | `read:audit` | SIEM event list (`limit` 1–200) + audit chain verification |
| GET | `/siem/live` | `read:audit` | Server-Sent Events stream of SIEM alerts; only events with an explicit `orgId` matching the caller's org are delivered (org-less events are never broadcast) |
| GET | `/audit/verify` | `read:audit` | Verify the keyed hash chain of audit/SIEM events; PostgreSQL verifies the full chain in keyset-paginated batches (no 2000-row cap) including cross-batch linkage |
| GET | `/watchdog/status` | Bearer | Watchdog loop status |
| POST | `/watchdog/check` | `read:audit` | Trigger a watchdog check |
| POST | `/audit/network` | `scan:run` + attestation | Network surface audit (real checks, no invented CVEs) |

### Device Assurance, Pentest & Zero-Day Hunt
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/pentest/run` | `scan:run` + attestation | Run endpoint hardening audit (`openPorts`, `tlsVersion`, `secureBootEnabled`, etc.). Returns `overallPosture`, failed/passed checks, correlated CVEs with bases, and `metrics.cvssBasis` (`none` when no failed signals). No fabricated CVSS fallback. |
| POST | `/zero-day/hunt` | `scan:run` + attestation | Run hunt over live target profile + `probeText`/`signalsText`. Returns `candidates` (confidence via workers `confidenceOf`, `cvssBasis: 'severity-class-estimate'`, `epss: null`, `epssNote`), `killChainStages`, `confirmedCves` (correlated published N-days with `published-nvd` scores, and CWE class precedents labeled `class-estimate`/`zeroDayClassCandidate`), `disclaimer`, `scoringModel`. Only caller-reported posture inputs (`openPorts`, `tlsVersion`, `secureBootEnabled`) are evaluated; omitted inputs are not assumed and are named as not reported in evidence. Supplied `firmwareId` must belong to the caller's org (404 otherwise). Optionally persists high-signal findings (`persistFindings`). |
| GET | `/zero-day/fleet` | `scan:run` | Fleet rollup per device; rows include `attackSurfaceScoreBasis: 'heuristic-composite'` |
| POST | `/device-tests/record` | `scan:run` | Record a manual/device test event. Omitted `cvss` defaults to `0`, never a fabricated score; persisted metrics include `cvssBasis`. Supplied `firmwareId` and `sessionId` must belong to the caller's org (404 otherwise). |
| GET | `/reports/dossier` | Bearer | Org/device dossier (`deviceId`, `limit`). Includes devices, findings with linked CVEs, `confirmedCves` with honesty fields, `testsAndAttacks` with `metrics` and `cvssBasis`, `auditChain`, watchdog incidents. Summary fields: `confirmedZeroDays` (true confirmed zero-days, normally 0), `confirmedFindings` (confidence `Confirmed`), `zeroDayClassCandidates`, `totalConfirmedCves`. |

### CVE Verification, Dynamic Attacks & Posture
| Method | Path | Auth | Description |
|---|---|---|---|
| POST | `/cve/verify` | Bearer | Live-verify CVE ids against NVD/CIRCL/MITRE. Never invents a match; offline lookups return an explicit "not verified online" state. If any registry fails, throttles, or returns an unusable payload, the result is uncached `existsOnInternet: null` rather than `false`; `false` requires definitive not-found answers. |
| GET | `/attacks/dynamic-catalog` | `read:devices` | Target-adaptive attack vector catalog derived from real devices/binaries/findings. Vectors include real CWE families, class precedent CVE ids (`cvePrecedent`), and `cvssBasis: 'class-estimate'`. |
| POST | `/attacks/dynamic-run` | `scan:run` | Execute selected/derived vectors against supplied target config (`protocol`, `openPorts`, `tlsVersion`, `secureBootEnabled`, etc.). Runs real endpoint audit + protocol fuzz primitives; results carry `cvssBasis` and `cveVerification[].confirmedZeroDay === false` for class precedents. Empirical `[endpoint-audit]` steps label `inputBasis=reported` or `reported+assumed-test-default(...)` when defaults are used. Supplied `deviceId`/`firmwareId` must belong to the caller's org (404 otherwise). |
| GET | `/posture/live-recommendations` | Bearer | Live posture/readiness recommendations from org devices/findings/audit chain |
| GET | `/security-posture` | Bearer | Combined static+self-scan security posture summary |
| GET | `/spatial/presence` | Bearer | Org XR presence peers (45 s TTL; empty rooms dropped) |
| POST | `/spatial/presence` | Bearer | Update own presence (`selectedBlockId`, `cursor`, `note`) |

### Infrastructure Operations (`/v1/ops`, `infraOps.ts`)
| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/load-balancer/status` | Bearer | Pool/node health, weights, strategy, active connections, metrics |
| POST | `/load-balancer/config` | `scan:run` | Set strategy (`round-robin`, `least-connections`, `weighted-response-time`), node weight/health |
| GET | `/self-scan/status` | Bearer | Self-scanner status, last findings, loop pause state |
| POST | `/self-scan/run` | `scan:run` | Trigger an immediate self-scan |
| POST | `/self-scan/toggle` | `scan:run` | Pause/resume self-scanner |

### Host Hardware Probes (`/v1/system`)
| Method | Path | Auth | Description |
|---|---|---|---|
| GET | `/usb-devices` | Bearer | Host USB PnP probe (rate limited 20/min in production); intentionally requires auth only, not attestation — see [`SECURITY.md`](./SECURITY.md) |
| GET | `/connected-devices` | Bearer | Unified host device probe (USB/serial/etc.) for Device Lab |

## 11. WebSocket Hub (`/v1/ops/ws`)

Connect to `ws(s)://<api-host>/v1/ops/ws?token=<accessToken>` (or
`Authorization: Bearer` header on non-browser clients).

- Upgrade validates `Origin` against `ALLOWED_ORIGINS`, verifies the access
  token and revocation list, caps clients at 250, max frame 8 KB, output buffer
  512 KB.
- Server frames: `ready`, `siem.event` (only to roles that can read audit and
  matching org), `spatial.peer` (org-scoped presence updates).
- Client frames: `{ "type": "spatial.cursor", "peer": { "username", "selectedBlockId", "cursor": [x,y,z] } }`
  (clamped/bounded server-side).
- Heartbeat ping every 30 s; unresponsive clients are terminated.

## 12. Web Reverse Proxy (`/api/proxy/[...path]`)

Next.js route handler forwarding `*` methods to the API. Only paths matching
`/v1/...`, `/health`, or `/ready` are accepted; cross-site mutation requests
are rejected; hop-by-hop headers are stripped; request/response bodies are
bounded (16 MB / 32 MB); upstream timeout is 25 s; per-IP limit is 120/min in
production (300 in dev); response includes `x-sf-proxied: 1` and security
headers.

## 13. Example Flow (curl)

```bash
API=http://localhost:4001

# Signup (Owner)
curl -s -X POST $API/v1/auth/signup -H 'Content-Type: application/json' \
  -d '{"orgName":"Acme","username":"alice","email":"alice@acme.test","password":"Str0ng!Passw0rd"}'

# Login -> tempToken, then verify TOTP (manualKey from signup/login response)
curl -s -X POST $API/v1/auth/login -H 'Content-Type: application/json' \
  -d '{"identifier":"alice@acme.test","password":"Str0ng!Passw0rd"}'
curl -s -X POST $API/v1/auth/verify-2fa -H 'Content-Type: application/json' \
  -d '{"tempToken":"<tempToken>","code":"<6-digit-code>"}'

# Register device + attestation, then run zero-day hunt
curl -s -X POST $API/v1/devices -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"gw-1","transport":"wifi"}'
curl -s -X POST $API/v1/attestations -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"deviceId":"<deviceId>","scope":"emulate,fuzz","legalBasis":"owner bench"}'
curl -s -X POST $API/v1/ops/zero-day/hunt -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H "x-attestation-id: <attestationId>" \
  -d '{"deviceId":"<deviceId>","openPorts":[1883],"tlsVersion":"TLSv1.0","secureBootEnabled":false,"probeText":"mqtt_subscribe_cb -> strcpy"}'
```
