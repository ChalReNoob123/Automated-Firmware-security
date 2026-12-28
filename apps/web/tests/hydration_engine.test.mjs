import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  buildTerminalReceipt,
  evaluateTerminalProvenanceSync,
} from '../app/lib/terminalVerifier.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, '../app');

test('3D hybrid stage hides boxy GLB overlay on studio photographs and darkens PBR materials', () => {
  const twinSrc = fs.readFileSync(path.join(appDir, 'components', 'HardwareTwin3DCanvas.tsx'), 'utf8');
  assert.match(twinSrc, /!hybridOverlay && \(\s*<GlbHardwareModel/);
  assert.match(twinSrc, /\{!hybridOverlay && !glbReady && renderedModel\}/);

  const genSrc = fs.readFileSync(path.resolve(__dirname, '../../../scripts/blender/generate_glb_assets.py'), 'utf8');
  // Must not leave chalky near-white baseColorFactor on dark anodized hardware housings
  assert.doesNotMatch(genSrc, /ECU_Housing", \(0\.90/);
  assert.doesNotMatch(genSrc, /RF_Chassis", \(0\.90/);
  assert.doesNotMatch(genSrc, /PCB_SolderMask", \(0\.95/);
});

test('Multi-page hydration engine v3, wave scheduler, CSS token sync, MCP server & scrolling particles are wired app-wide', () => {
  const engineSrc = fs.readFileSync(path.join(appDir, 'lib', 'hydrationEngine.ts'), 'utf8');
  assert.match(engineSrc, /class MultiPageHydrationEngine/);
  assert.match(engineSrc, /useSyncExternalStore/);
  assert.match(engineSrc, /useElementHydration/);
  assert.match(engineSrc, /IntersectionObserver/);
  assert.match(engineSrc, /requestIdleCallback/);
  assert.match(engineSrc, /export function computeHydrationTier/);
  assert.match(engineSrc, /export function computeHydrationScore/);
  assert.match(engineSrc, /PerformanceObserver/);
  assert.match(engineSrc, /__SF_HYDRATION__/);
  assert.match(engineSrc, /version: '3\.0'/);
  assert.match(engineSrc, /scheduleWave/);
  assert.match(engineSrc, /scrollingFast/);
  assert.match(engineSrc, /prefetchRoute/);
  assert.match(engineSrc, /--sf-hydration-blur/);
  assert.match(engineSrc, /promoteElement/);
  assert.match(engineSrc, /hydrateAll/);
  assert.match(engineSrc, /longtask/);
  assert.match(engineSrc, /layout-shift/);
  assert.match(engineSrc, /largest-contentful-paint/);
  assert.match(engineSrc, /durationThreshold: 40/);

  const boundarySrc = fs.readFileSync(path.join(appDir, 'components', 'HydrationBoundary.tsx'), 'utf8');
  assert.match(boundarySrc, /HydrationRouteTracker/);
  assert.match(boundarySrc, /HydrationBoundary/);
  assert.match(boundarySrc, /HydrationStatusPill/);
  assert.match(boundarySrc, /sf-hydration-popover/);
  assert.match(boundarySrc, /sf-hydration-skeleton/);
  assert.match(boundarySrc, /sf-hydration-grade/);
  assert.match(boundarySrc, /Export JSON/);
  assert.match(boundarySrc, /Hydrate All/);
  assert.match(boundarySrc, /onPointerEnter/);
  assert.match(boundarySrc, /beforeprint/);

  const homeSrc = fs.readFileSync(path.join(appDir, 'page.tsx'), 'utf8');
  assert.match(homeSrc, /landing-hero/);
  assert.match(homeSrc, /landing-showcase/);
  assert.match(homeSrc, /landing-prove/);

  const mpSrc = fs.readFileSync(path.join(appDir, 'components', 'MultiPageWorkspace.tsx'), 'utf8');
  assert.match(mpSrc, /<HydrationBoundary/);
  assert.match(mpSrc, /deferRender=\{idx > 1\}/);

  const hudSrc = fs.readFileSync(path.join(appDir, 'components', 'PerfHud.tsx'), 'utf8');
  assert.match(hudSrc, /useHydrationSnapshot/);
  assert.match(hudSrc, /Dynamic hydration engine status/);

  const shellSrc = fs.readFileSync(path.join(appDir, 'components', 'AppShell.tsx'), 'utf8');
  assert.match(shellSrc, /<HydrationRouteTracker \/>/);
  assert.match(shellSrc, /<ScrollParticleField \/>/);

  const particleSrc = fs.readFileSync(path.join(appDir, 'components', 'ScrollParticleField.tsx'), 'utf8');
  assert.match(particleSrc, /Float32Array/);
  assert.match(particleSrc, /window\.scrollY/);
  assert.match(particleSrc, /visibilitychange/);
  assert.match(particleSrc, /budgets\.particleCount/);

  const css = fs.readFileSync(path.join(appDir, 'cinematic.css'), 'utf8');
  assert.match(css, /\.sf-scroll-particles/);
  assert.match(css, /--sf-hydration-blur:\s*12px/);
  assert.match(css, /-webkit-backdrop-filter:\s*blur\(var\(--sf-hydration-blur, 12px\)\) saturate\(var\(--sf-hydration-saturate, 1\.24\)\);\s*backdrop-filter:\s*blur\(var\(--sf-hydration-blur, 12px\)\) saturate\(var\(--sf-hydration-saturate, 1\.24\)\)/);
  assert.match(css, /transform-style:\s*flat/);
  assert.match(css, /prefers-reduced-transparency:\s*reduce/);
  assert.match(css, /\.sf-hydration-pill/);
  assert.match(css, /\.sf-hydration-popover/);
  assert.match(css, /\.sf-hydration-skeleton/);
  assert.match(css, /@keyframes sf-hydration-reveal/);

  const mcpSrc = fs.readFileSync(path.resolve(__dirname, '../../../scripts/hydration-mcp-server.mjs'), 'utf8');
  assert.match(mcpSrc, /sentinelforge-hydration-mcp/);
  assert.match(mcpSrc, /inspect_hydration/);
  assert.match(mcpSrc, /audit_hydration_tiers/);

  const nextCfg = fs.readFileSync(path.resolve(__dirname, '../next.config.js'), 'utf8');
  assert.match(nextCfg, /connect-src 'self' blob:/);
  assert.match(nextCfg, /allowedDevOrigins/);

  const labSrc = fs.readFileSync(path.join(appDir, 'lab', 'AndroidLab.tsx'), 'utf8');
  assert.match(labSrc, /3D PBR Twin/);
  assert.match(labSrc, /HardwareTwin3DCanvas/);
});

test('Terminal provenance verifier distinguishes synthetic fixtures from backend engine runs honestly', async () => {
  const fixtureEval = evaluateTerminalProvenanceSync({
    mode: 'sandboxed-fixture',
    targetId: null,
    sessionId: null,
    scenarioIds: ['mirai-telnet'],
    transcriptLines: ['banner check'],
    cveVerifiedOnlineCount: 0,
    zeroDayCandidatesCount: 0,
    corroboratedEngineCount: 0,
  });
  assert.equal(fixtureEval.provenance, 'fixture-simulation');
  assert.equal(fixtureEval.isLiveExploit, false);
  assert.equal(fixtureEval.falsePositiveRisk, 'high');
  assert.match(fixtureEval.label, /NOT A LIVE EXPLOIT/i);

  const engineReceipt = await buildTerminalReceipt({
    mode: 'dynamic-worker',
    targetId: 'fw-001',
    sessionId: 'dyn-run-1',
    scenarioIds: ['mirai-telnet', 'riscv-pmp-config-bypass'],
    transcriptLines: ['worker step 1', 'worker step 2'],
    cveVerifiedOnlineCount: 2,
    zeroDayCandidatesCount: 0,
    corroboratedEngineCount: 2,
  });
  assert.equal(engineReceipt.provenance, 'engine-corroborated');
  assert.equal(engineReceipt.isLiveExploit, false);
  assert.equal(engineReceipt.falsePositiveRisk, 'low');
  assert.ok(engineReceipt.digestHex.length >= 16);
});

test('AttackRunner execution mode badge, target URI & terminal prompt stay strictly hydrated and synced', () => {
  const atkSrc = fs.readFileSync(path.join(appDir, 'attacks', 'AttackRunner.tsx'), 'utf8');
  assert.match(atkSrc, /useHydrated\(\)/);
  assert.match(atkSrc, /sf_atk_exec_mode_v1/);
  assert.match(atkSrc, /data-exec-mode=\{activeExecMode\}/);
  assert.match(atkSrc, /<Badge tone=\{modeBadgeTone\}>\{modeBadgeLabel\}<\/Badge>/);
  assert.match(atkSrc, /<Code>\{activeTargetUri\}<\/Code>/);
  assert.match(atkSrc, /SANDBOXED FIXTURE · ISOLATED/);
  assert.match(atkSrc, /ATTESTED DIGITAL TWIN · LIVE/);
  assert.match(atkSrc, /ATTESTED TWIN · LOCKED/);
  assert.match(atkSrc, /pending-attestation:\/\/sign-in-required/);
});
