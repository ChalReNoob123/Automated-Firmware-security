# UX & Accessibility Review

Scope: the web console (`apps/web`), covering navigation, workspace
partitioning, forms, status feedback, motion, keyboard paths, and the honesty
of user-facing labels (trust is part of UX).

## 1. Navigation & Landmarks (Requirement 14)

Implemented / verified:

- **Skip link:** `.sf-skip-link` anchored to `#sf-main-content` at the top of
  `AppShell.tsx`; styled visible on focus in `cinematic.css`.
- **Main landmark:** `AppShell.tsx` now renders
  `<main id="sf-main-content" tabIndex={-1} className="sf-main-area">` (was a
  `<div>`), so the skip link lands on a programmatically focusable `<main>`
  landmark and screen-reader landmark navigation works.
- **Workspace tab semantics:** `MultiPageWorkspace.tsx` exposes
  `role="tablist"`, `role="tab"`, `role="tabpanel"`, quick page-jump group with
  `aria-label`, keyboard navigation with focus management (`tabRefs.current[...]
  .focus()`), URL-synced `?view=` state, print-all mode (`aria-hidden` container
  for the non-interactive print layout), and decorative dots marked
  `aria-hidden`.
- **Route coverage:** 13 top-level routes (`/`, `/dashboard`, `/intake`,
  `/telemetry`, `/devices`, `/lab`, `/emulator`, `/attacks`, `/audit`,
  `/radar`, `/reports`, `/copilot`, `/account`) plus guides and
  `/findings/[id]`; `helpGuides.ts` covers all 13 routes and is tested.

## 2. Forms, Feedback & Trust Labels

- Async status regions use `role="status"` / `aria-live="polite"` where the UI
  mutates results (e.g. `AttackRunner.tsx`, `CopilotPanel.tsx`,
  `CveVerifyPanel.tsx`).
- Honest reporting labels are a UX improvement as well as an integrity fix:
  - Reports badges distinguish `CWE CLASS PRECEDENT — ESTIMATE` from
    `N-DAY SBOM — PUBLISHED CVE` based on `matchKind`.
  - KPIs read `Confirmed findings` and `CVE correlations`; estimate values are
    marked `CVSS ≈ … (class est.)` in screen, CSV, print, and HTML exports.
  - Finding detail explains that analysis findings may carry a
    `severity-class estimate`.
  - Attack Runner verdicts state fixture reproduction
    (`Reproduced … on sandboxed fixture twin …`) and never claim confirmed
    zero-days (`confirmedZeroDay: false`).
  - Module copy (Android Lab, Reports, manual command examples) uses "Correlated
    CVE & CWE Benchmarks", "Open Full CVE Correlation Report", and
    `"confirmedZeroDay":false`.
- Error messages returned by the API are structured `{ error }` JSON so forms
  render actual reasons rather than raw HTTP codes (rate-limit messages
  included).

## 3. Motion & Visual Accessibility

- `useSafeReducedMotion.ts` tracks `(prefers-reduced-motion: reduce)` live via
  `matchMedia` and is used by dashboard, account, attacks, Copilot, auth video
  stage, and other animated views.
- `cinematic.css` contains extensive `prefers-reduced-motion: reduce` overrides
  that disable transitions/animations, plus `prefers-reduced-motion:
  no-preference` gating for animation-only blocks. `ArtPanel`, `CinematicHero`,
  `ClickFx`, `Cursor`, `PageCanvas`, and `DeviceReel` each check reduced-motion
  and render a static frame or skip pointer/scroll animation.
- Decorative visuals (dots, print duplicate, 3D/canvas layers) are marked
  `aria-hidden` with textual equivalents in the surrounding panels; complex 3D
  scenes are not the only way to reach any action.
- Next.js config disables production browser source maps and strips debug
  console chatter while keeping `warn`/`error`, reducing noise and payload.

## 4. Performance-as-UX

- SSR/hydration is deterministic (`useHydrated`, external store) with no
  client-only Suspense bailouts for core layout.
- Hashed Next static assets are served `Cache-Control: public, max-age=31536000,
  immutable`; images use AVIF/WebP; package imports are optimized for
  `framer-motion`, `three`, and React Three Fiber.
- Heavy workspaces are partitioned via `MultiPageWorkspace` so each view loads
  less content, and the Device Lab page asserts render in E2E.

## 5. Known Gaps & Recommendations

| Area | Gap | Recommendation |
|---|---|---|
| 3D/canvas scenes | Decorative scenes have text summaries but no full keyboard-equivalent exploration of 3D content. | Keep all actionable controls in DOM panels (already true); if richer interaction is added, provide a list/table view. |
| Manual visual audit | Automated tests are source-contract assertions; no automated axe/Lighthouse or screen-reader run was executed in this environment. | Run axe/Lighthouse CI against the built pages and include a manual screen-reader pass before launch. |
| Colour contrast | Design tokens come from the existing dark theme; not re-measured here. | Verify primary/secondary text and status colors against WCAG 2.2 AA with a contrast checker in CI. |
| Live regions | Present on key async panels, not universally on every small status update. | Audit remaining form components and add `role="status"` where results swap in place. |
| Localization | Strings are English-only. | If localization is required, externalize strings and add an RTL/pluralization pass. |

## 6. Verification

- `apps/web/tests/honesty_a11y.test.mjs` asserts the skip link target and
  `<main>` landmark, honest label contracts in Reports/AttackRunner/AndroidLab/
  FindingDetail/manualCommands, and no client-side `confirmedZeroDay: true`.
- Existing web contract tests (`hydration.test.mjs`, `perf_help_ui.test.mjs`,
  `attacks_reports_copilot.test.mjs`, `dock_redesign.test.mjs`,
  `round38_perf_web.test.mjs`, etc.) cover reduced-motion handling, layout
  helpers, help guide field completeness, and pinned report tokens.
- E2E loads `/` and `/lab` and checks CSP/security headers and static asset
  caching.
