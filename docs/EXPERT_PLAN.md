# SentinelForge — Expert Implementation Plan (Nine-Part Upgrade)

## Scope
This plan covers the nine requested improvements: firmware analysis performance and memory, broader
architecture/file-format coverage, lower false positives, stronger zero-day/vulnerability assessment,
real Device Lab host detection with 3D-style bench models, web performance/responsiveness, automated
end-to-end testing, a staged engineering approach, and production-readiness cleanup (code quality and
removal of demo data from production paths).

## Guiding Principles
- **Evidence over fabrication.** Every finding, CVE reference, and risk score must cite real observed
  evidence (bytes, strings, ELF headers, symbolic verdicts, taint paths, fuzzer output, audit logs).
  Never synthesize fake CVE IDs, fake CVSS scores, or fake telemetry.
- **Honest labeling.** Sample/demo endpoints and fixtures stay available in development/tests but are
  disabled in production unless explicitly allowed. Estimated risk scores are labeled as estimates.
- **Pinned contracts stay green.** Existing web tests and API authorization tests are contracts. Any
  test change is limited to assertions that directly contradict the honesty goals.
- **Measure and bound.** All binary scanners are bounded in time/memory; allocations are reused where
  hot loops run.

## Workstream 1 — Performance & Memory (workers/API/web)
- Reuse one histogram buffer in `analyzeEntropy` instead of allocating a `Uint32Array(256)` per window.
- Extract printable strings and compute the unpack plan once per pipeline run; share between static,
  SBOM, binary-intel, crypto/kernel and zero-day stages.
- Keep CPU-heavy work behind the worker pool where existing contracts allow (`jobsDispatched` counts
  must stay stable).
- Web: memoize expensive derived UI state, keep timers visibility-aware, avoid layout-triggering work
  in the Device Lab bench, and add long-lived caching/compression headers where safe.

## Workstream 2 — Architectures & File Formats
- Extend ELF machine decoding in `binary.ts` (ARM/AArch64, MIPS32/64, PowerPC/PPC64, RISC-V 32/64,
  Xtensa, ARC, AVR, MSP430, OpenRISC, SuperH, MicroBlaze, LoongArch, etc.) and expose `isa`,
  `bigEndian` alongside `machine`.
- Extend container detection and pure-TS superblock probes in `unpack.ts` for SquashFS, CramFS, ROMFS,
  UBIFS, EROFS, ext2/3/4, YAFFS2, ISO9660, cpio, tar, FIT/DTB, UBI, gzip, xz, zip, bzip2, lzma, lz4,
  zstd, lzop, TRX, uImage and ELF. Keep native extraction opt-in.
- Add PowerPC/PPC64/PPC64LE, MIPS64/MIPS64EL and RISC-V 32 to the QEMU arch mapping and API schema,
  and derive the correct arch from ELF class/endianness.

## Workstream 3 — Accuracy & False-Positive Reduction
- Add an evidence-graded `zeroDayAssessment` layer that combines heuristic factors with symbolic
  verdicts, unsanitized taint paths, fuzz crashes, protocol findings, crypto/kernel audits, entropy and
  hardening observations.
- Suppress heuristic hits that a symbolic guard proves safe when no independent corroboration exists.
- Keep consensus requiring two independent engine families; label single-engine items `needs-review`.
- Remove demo advisories from the API's production SBOM advisory list.

## Workstream 4 — Attack Simulation & Vulnerability Assessment
- Replace fabricated per-target CVE/CWE/CVSS generation in `dynamicAttackEngine` with real class
  precedents from the vulnerability rule base, real CWE families, and clearly labeled exposure
  estimates. Track vectors with non-CVE IDs, not invented CVE numbers.
- Preserve deterministic per-target vector IDs and empirical execution steps (endpoint audit,
  protocol differential fuzzing, online CVE lookup of class precedents).
- Update `dynamic_attack_engine.test.ts` only where it asserted fabricated unique CVEs/CVSS.

## Workstream 5 — Device Lab (real detection + 3D models)
- Add a browser hardware probe module (`deviceProbe.ts`) using WebUSB, WebHID, Web Serial and Web
  Bluetooth (capability-detected; only devices the user has already granted, plus optional chooser
  prompts). Classify by USB class code, VID/PID and name, and merge with `/v1/system/connected-devices`.
- Keep the server PnP probe as the primary host detection on Windows and show source badges.
- Upgrade `DeviceBenchModel.tsx` to isometric/extruded 3D-style SVG models for every device class with
  a real identity overlay (VID:PID, manufacturer, serial, source). Keep `<svg>` and never use
  `dangerouslySetInnerHTML`.

## Workstream 6 — Web Performance & Responsiveness
- Keep Device Lab polling visibility-aware; avoid re-rendering the bench model on log ticks.
- Add `/lab` device probe merging without blocking first paint.
- Verify production build succeeds and key pages render under `next start`.
- `next.config.js`: immutable one-year cache headers for `/_next/static/*`, AVIF/WebP image
  formats, `optimizePackageImports` for framer-motion/three/r3f, `removeConsole` (excluding
  errors/warnings), no production browser source maps, and existing security headers preserved.
- `DeviceBenchModel` is memoized; the hero WebGL scene stays `next/dynamic` split; system font
  stack avoids render-blocking font fetches. Covered by `apps/web/tests/round38_perf_web.test.mjs`.

## Workstream 7 — Automated E2E Testing
- Add `apps/e2e` (Node test runner, no browser dependency) that boots the built API and web server
  on ephemeral ports and exercises: health/capabilities, signup → login → TOTP, device creation +
  attestation, firmware upload, pipeline run with real metrics, dynamic attack catalog/run, Device Lab
  page load and static assets, and production demo-route gating.
- Wire `npm run test:e2e` at the repo root and document prerequisites (built workspaces).

## Workstream 8 — Production Readiness & Demo Gating
- Gate `/v1/graph/demo`, `/v1/radar/demo`, `/v1/findings/demo` and pipeline `profile: 'demo'` behind
  non-production environments (or explicit `ALLOW_DEMO_ROUTES=1`) so production serves no demo data.
- Remove demo advisories from production advisory matching; keep `demoAdvisories()` exported for the
  gated demo endpoint and CLI/tests.
- Copilot (`routes/copilot.ts`) gates the canned `DEMO_GRAPH`/`demo_graph` tool in production: production
  chat returns an honest "no graph attached" message and production playbooks derive graph/taint
  evidence from the caller's real firmware/probe text (or run `attack_paths` on real taint paths).
- Clean up unused imports and ensure strict typechecks pass across all workspaces.

## Verification Results
- Workers: 7 files / 74 tests passing; typecheck clean. New `tests/round38_expansion.test.ts`
  covers MIPS64/BE/PowerPC/RISC-V/AArch64/Xtensa ELF decoding, new container probes (ext, cramfs,
  romfs, tar, fit-dtb, bz2/lz4/zstd/lzop/xz/cpio), QEMU arch routing/override, `buildTwin` derived
  arch, and zero-day evidence grading + guarded suppression.
- API: 14 files / 128 tests passing; typecheck + build clean. `deviceAssurance` no longer injects
  demo advisories into production SBOM matching; demo routes/pipeline profile are 404 in production.
- Web: 41 tests passing; typecheck + production build clean (31 routes). New `deviceProbe` helpers and
  3D-style bench model verified; browser hardware probe integrated into Device Lab.
- Packages: graph-service 5 tests, mcp-servers 8 tests passing.
- Root typecheck and `npm run build:workspaces` clean.
- Automated E2E: 3 tests passing (`npm run test:e2e`) against the built production API + Next server
  on ephemeral ports, including production demo-route gating, Copilot demo-graph gating, pipeline
  metrics/zero-day assessment, dynamic attack catalog/run, Device Lab page/assets, and immutable
  `Cache-Control` on hashed static assets.

## Verification Matrix
| Suite | Command |
|---|---|
| Workers unit/integration | `cd apps/workers && npm run typecheck && npm test` |
| API authz/integration | `cd apps/api && npm run typecheck && npm test` |
| Web contract tests | `cd apps/web && npm test && npm run typecheck` |
| Production builds | `npm run build:workspaces` |
| Automated E2E | `npm run test:e2e` |

## Follow-up: Requirements 10–17 (Recorded after `6ff5eac`)

The follow-on plan and workstream record is [`PROFESSIONAL_PLAN.md`](./PROFESSIONAL_PLAN.md),
with supporting technical documentation:

- [`ARCHITECTURE.md`](./ARCHITECTURE.md) — components, data flow, storage, scaling limits
- [`API.md`](./API.md) — endpoint reference and honesty/provenance fields
- [`DEPLOYMENT.md`](./DEPLOYMENT.md) — env vars, migrations, Vercel and Kubernetes deployment
- [`SECURITY.md`](./SECURITY.md) — threat model, audit findings, residual risks, data handling
- [`UX_ACCESSIBILITY.md`](./UX_ACCESSIBILITY.md) — UX/a11y improvements and known gaps
- [`TESTING.md`](./TESTING.md) — test inventory and how each layer verifies behavior

Follow-up verification results (same repository, built production servers):

- Root typecheck clean; `npm run build:workspaces` clean (workers, graph-service, mcp-servers, API,
  Next.js 29 routes).
- Web contract tests: 10 files / 47 tests passing (41 pre-existing contracts unchanged + 6 new
  honesty/accessibility assertions).
- Workers: 7 files / 74 tests passing; graph-service: 5 tests; mcp-servers: 8 tests.
- API: 15 files / 133 tests passing (128 pre-existing + 5 new honesty/provenance integration tests;
  only `dynamic_attack_engine.test.ts` was modified among pre-existing API tests, for the honest
  class-precedent model).
- Automated E2E: 3 tests passing against the built API + Next server, now additionally asserting
  zero-day hunt/pentest/dossier honesty, candidate `epss: null` and bases, manual test default
  `cvss: 0`, and persisted event metric provenance.
- `npm run audit:prod`: `found 0 vulnerabilities`.
