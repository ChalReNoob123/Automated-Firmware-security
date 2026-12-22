import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = join(dirname(fileURLToPath(import.meta.url)), '..', 'app');

function walkTsx(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    const st = statSync(full);
    if (st.isDirectory()) out.push(...walkTsx(full));
    else if (/\.(ts|tsx)$/.test(name)) out.push(full);
  }
  return out;
}

test('no component calls framer-motion useReducedMotion directly (must use useSafeReducedMotion)', () => {
  const offenders = [];
  for (const file of walkTsx(appRoot)) {
    const src = readFileSync(file, 'utf8');
    if (/\buseReducedMotion\b/.test(src)) {
      offenders.push(file);
    }
  }
  assert.deepEqual(offenders, [], `Found unguarded framer-motion useReducedMotion: ${offenders.join(', ')}`);
});

test('useSafeReducedMotion initializes false on SSR and syncs in useEffect', () => {
  const hookSrc = readFileSync(join(appRoot, 'lib', 'useSafeReducedMotion.ts'), 'utf8');
  assert.match(hookSrc, /useState\(false\)/);
  assert.match(hookSrc, /useEffect\(/);
  assert.match(hookSrc, /prefers-reduced-motion:\s*reduce/);
});

test('ScrollProgress and MarqueeBand guard useScroll styles until client mount', () => {
  const spSrc = readFileSync(join(appRoot, 'ScrollProgress.tsx'), 'utf8');
  const mbSrc = readFileSync(join(appRoot, 'MarqueeBand.tsx'), 'utf8');
  const logoSrc = readFileSync(join(appRoot, 'components', 'BrandLogo.tsx'), 'utf8');
  const navSrc = readFileSync(join(appRoot, 'Nav.tsx'), 'utf8');

  assert.match(spSrc, /if \(!mounted \|\| reduced\) return null;/);
  assert.match(mbSrc, /!mounted \|\| reduced \? undefined/);
  assert.match(logoSrc, /useId\(\)/);
  assert.match(navSrc, /<aside[\s\S]*BrandLogo/);
});

test('Audio is always enabled by default without toggle chrome and Login/Signup are isolated from Nav', () => {
  const sfxSrc = readFileSync(join(appRoot, 'audio', 'sfx.ts'), 'utf8');
  const navSrc = readFileSync(join(appRoot, 'Nav.tsx'), 'utf8');
  const menuSrc = readFileSync(join(appRoot, 'MenuOverlay.tsx'), 'utf8');
  const shellSrc = readFileSync(join(appRoot, 'components', 'AppShell.tsx'), 'utf8');

  assert.match(sfxSrc, /export function audioPreferred\(\): boolean \{\s*return typeof window !== 'undefined';\s*\}/);
  assert.match(sfxSrc, /export function sfxComplete\(\)/);
  assert.doesNotMatch(navSrc, /SoundToggle/);
  assert.doesNotMatch(navSrc, /href="\/login"/);
  assert.doesNotMatch(navSrc, /href="\/signup"/);
  assert.match(navSrc, /Intl\.DateTimeFormat/);
  assert.match(navSrc, /AUDIO \+ HAPTIC ACTIVE/);
  assert.doesNotMatch(menuSrc, /href="\/login"/);
  assert.match(shellSrc, /new Set\(\['\/login', '\/signup'\]\)/);
  assert.match(shellSrc, /router\.replace\('\/login\?next=\/'\)/);
  assert.ok(existsSync(join(appRoot, 'intake', 'page.tsx')));
  assert.ok(existsSync(join(appRoot, 'telemetry', 'page.tsx')));

  const authSrc = readFileSync(join(appRoot, 'auth', 'AuthForm.tsx'), 'utf8');
  const copilotSrc = readFileSync(join(appRoot, 'CopilotPanel.tsx'), 'utf8');
  assert.match(authSrc, /\/v1\/auth\/oauth\/google\/start/);
  assert.match(authSrc, /Google/);
  assert.doesNotMatch(authSrc, /github/i);
  assert.match(copilotSrc, /\/v1\/copilot\/automate/);
});

test('Device Lab connects to backend device, firmware, emulator twin, and pentest endpoints without SSR Date drift', () => {
  const labSrc = readFileSync(join(appRoot, 'lab', 'AndroidLab.tsx'), 'utf8');
  const helperSrc = readFileSync(join(appRoot, 'lab', 'labHelpers.ts'), 'utf8');

  assert.match(labSrc, /useState<Date \| null>\(null\)/);
  assert.match(labSrc, /\/v1\/devices/);
  assert.match(labSrc, /\/v1\/firmware/);
  assert.match(labSrc, /\/v1\/pipeline\/runs/);
  assert.match(labSrc, /\/v1\/emulator\/sessions/);
  assert.match(labSrc, /\/v1\/ops\/pentest\/run/);
  assert.match(helperSrc, /verify-ota/);
  assert.match(helperSrc, /scan-ports/);
  assert.match(helperSrc, /buildLabDiagnosticBundle/);
});

test('SSR root cards use initial={false} and 24/7 PostgreSQL host launcher is wired', () => {
  for (const rel of [
    'DeviceWizard.tsx',
    'EmulatorPanel.tsx',
    'radar/RadarClient.tsx',
    'audit/AuditConsole.tsx',
    'motionKit.tsx',
  ]) {
    const src = readFileSync(join(appRoot, rel), 'utf8');
    assert.match(src, /initial=\{false\}/, `${rel} should use initial={false} on SSR-rendered motion elements`);
  }
  const authSrc = readFileSync(join(appRoot, 'auth', 'AuthForm.tsx'), 'utf8');
  assert.match(authSrc, /Copy callback URL/);
  assert.match(authSrc, /\/v1\/auth\/oauth\/status/);
  assert.match(authSrc, /Re-check status/);
  const navSrc = readFileSync(join(appRoot, 'Nav.tsx'), 'utf8');
  assert.match(navSrc, /Filter modules…/);
  assert.doesNotMatch(navSrc, /sf-cmd-trigger|sf:palette:open|\/xr\b|XR Blocks/);
  assert.ok(!existsSync(join(appRoot, 'xr')), 'XR Blocks page directory must be removed');
  const capSrc = readFileSync(join(appRoot, 'CapabilityIndex.tsx'), 'utf8');
  assert.match(capSrc, /href=\{href\}/);

  const repoRoot = join(appRoot, '..', '..', '..');
  const hostSrc = readFileSync(join(repoRoot, 'scripts', 'host-24x7.mjs'), 'utf8');
  assert.match(hostSrc, /embedded-postgres/);
  assert.match(hostSrc, /_sf_migrations/);
  assert.match(hostSrc, /CREATE DATABASE sentinelforge/);
  assert.ok(existsSync(join(repoRoot, '.env.example')));

  const stageSrc = readFileSync(join(appRoot, 'components', 'Interactive3DModelStage.tsx'), 'utf8');
  assert.match(stageSrc, /useSafeReducedMotion/);
  for (const plate of ['reel-1.jpg', 'reel-2.jpg', 'reel-3.jpg', 'reel-4.jpg', 'reel-5.jpg', 'reel-6.jpg']) {
    assert.ok(existsSync(join(appRoot, '..', 'public', 'devices', plate)), `missing generated 3D plate ${plate}`);
  }
});

test('hydration & RAF viewport performance guards are active across animated surfaces', () => {
  const showcaseSrc = readFileSync(join(appRoot, 'Showcase.tsx'), 'utf8');
  assert.doesNotMatch(showcaseSrc, /initial="hidden"/);
  const kitSrc = readFileSync(join(appRoot, 'motionKit.tsx'), 'utf8');
  assert.doesNotMatch(kitSrc, /initial="hidden"/);

  for (const rel of ['FluidScene.tsx', 'ArtPanel.tsx', 'components/Interactive3DModelStage.tsx', 'auth/AuthVideoStage.tsx']) {
    const src = readFileSync(join(appRoot, rel), 'utf8');
    assert.match(src, /IntersectionObserver/, `${rel} should pause off-screen RAF loops`);
    assert.match(src, /visibilitychange/, `${rel} should pause RAF loops when tab is hidden`);
  }
  const cursorSrc = readFileSync(join(appRoot, 'Cursor.tsx'), 'utf8');
  assert.match(cursorSrc, /if \(!settled\)/);
});

test('crash boundaries, zero-alloc fluid baking, and clean 2D backdrops are active without ray-tracing or HDR overhead', () => {
  assert.ok(existsSync(join(appRoot, 'global-error.tsx')));
  assert.ok(existsSync(join(appRoot, 'components', 'RenderBoundary.tsx')));

  const threeEnvSrc = readFileSync(join(appRoot, 'lib', 'threeEnv.ts'), 'utf8');
  assert.match(threeEnvSrc, /safeRenderTargetType/);
  assert.match(threeEnvSrc, /attachContextLossRecovery/);
  assert.doesNotMatch(threeEnvSrc, /getHdrStudioFloatData|getHdrStudioHalfData|createHdrCircuitMap|floatToHalf/);

  const postFxSrc = readFileSync(join(appRoot, 'post', 'PostFX.tsx'), 'utf8');
  assert.match(postFxSrc, /safeRenderTargetType\(gl\)/);
  assert.match(postFxSrc, /isContextLost/);

  for (const scene of ['HeroScene.tsx', 'StoryScene.tsx']) {
    const src = readFileSync(join(appRoot, scene), 'utf8');
    assert.match(src, /RenderBoundary/, `${scene} should isolate GPU/3D faults with RenderBoundary`);
    assert.doesNotMatch(src, /createHdrCircuitMap/);
  }

  const pageCanvasSrc = readFileSync(join(appRoot, 'canvases', 'PageCanvas.tsx'), 'utf8');
  assert.match(pageCanvasSrc, /getCachedGlowStamp/);
  assert.match(pageCanvasSrc, /IntersectionObserver/);
  assert.doesNotMatch(pageCanvasSrc, /RT_FRAG|HDR_COMPOSITE_FRAG|EXT_color_buffer_float|RGBA16F/);

  const fluidSrc = readFileSync(join(appRoot, 'FluidScene.tsx'), 'utf8');
  assert.match(fluidSrc, /bakeAuraSprite/);
  assert.doesNotMatch(fluidSrc.slice(fluidSrc.indexOf('const paint')), /createRadialGradient/);

  const footerSrc = readFileSync(join(appRoot, 'Footer.tsx'), 'utf8');
  assert.match(footerSrc, /sf-footer-grid/);
  assert.match(footerSrc, /FOOTER_GROUPS/);
  assert.match(footerSrc, /Command & Telemetry/);
  assert.match(footerSrc, /Hardware & Twin/);
  assert.match(footerSrc, /Security & Intelligence/);

  const loginSrc = readFileSync(join(appRoot, 'login', 'page.tsx'), 'utf8');
  const signupSrc = readFileSync(join(appRoot, 'signup', 'page.tsx'), 'utf8');
  assert.match(loginSrc, /sf-auth-footer-bar/);
  assert.match(signupSrc, /sf-auth-footer-bar/);

  const labSrc = readFileSync(join(appRoot, 'lab', 'AndroidLab.tsx'), 'utf8');
  assert.match(labSrc, /Snapshot state could not be parsed safely/);

  const twin3dSrc = readFileSync(join(appRoot, 'components', 'HardwareTwin3DCanvas.tsx'), 'utf8');
  assert.match(twin3dSrc, /RenderBoundary/);
  assert.match(twin3dSrc, /RoomEnvRig/);
  assert.match(twin3dSrc, /GatewayPcbModel/);
  assert.match(twin3dSrc, /TpmEnclaveModel/);
  assert.match(twin3dSrc, /FidoUefiModel/);

  const artSrc = readFileSync(join(appRoot, 'ArtPanel.tsx'), 'utf8');
  assert.match(artSrc, /project3D/);

  const curtainSrc = readFileSync(join(appRoot, 'RouteCurtain.tsx'), 'utf8');
  assert.match(curtainSrc, /sf-curtain-iris/);
  assert.match(curtainSrc, /sf-curtain-flare/);
  assert.match(curtainSrc, /4K UHD/);

  const autoTourSrc = readFileSync(join(appRoot, 'components', 'Interactive3DModelStage.tsx'), 'utf8');
  assert.doesNotMatch(autoTourSrc, /<button|<input|role="tab"/);
  assert.match(autoTourSrc, /AUTO-TOUR/);

  const reelSrc = readFileSync(join(appRoot, 'DeviceReel.tsx'), 'utf8');
  assert.doesNotMatch(reelSrc, /<button|<input|sf-reel-controls/);
  assert.match(reelSrc, /AUTO-TOUR/);

  const emuSrc = readFileSync(join(appRoot, 'EmulatorPanel.tsx'), 'utf8');
  assert.doesNotMatch(emuSrc, /Interactive3DModelStage/);

  const labFullSrc = readFileSync(join(appRoot, 'lab', 'AndroidLab.tsx'), 'utf8');
  assert.match(labFullSrc, /\/v1\/system\/connected-devices/);
  assert.match(labFullSrc, /runBehaviorOperation/);

  const usbSrc = readFileSync(join(appRoot, 'UsbConnector.tsx'), 'utf8');
  assert.match(usbSrc, /\/v1\/system\/connected-devices/);
  assert.match(usbSrc, /CONNECTED VIA USB/);
  assert.match(usbSrc, /CONNECTED VIA WIRELESS/);
  assert.match(usbSrc, /runQuickZeroDayHunt/);

  // Reverse proxy + clean hybrid video overlay + hardened Nav dock + Zero-Day upgrades
  const proxyRoute = readFileSync(join(appRoot, 'api', 'proxy', '[...path]', 'route.ts'), 'utf8');
  const edgeProxy = readFileSync(join(appRoot, '..', 'proxy.ts'), 'utf8');
  assert.match(proxyRoute, /checkProxyRateLimit/);
  assert.match(proxyRoute, /Cross-site mutation denied/);
  assert.match(edgeProxy, /SENSITIVE_PROBE_RE/);
  assert.match(edgeProxy, /Cross-Origin-Resource-Policy/);

  const cssSrc = readFileSync(join(appRoot, 'cinematic.css'), 'utf8');
  assert.match(cssSrc, /\.sf-session-card\s+\.sf-user-chip[\s\S]*?text-overflow:\s*ellipsis/);
  assert.match(cssSrc, /\.sf-nav-dock\s*\{[\s\S]*?min-width:\s*0/);

  assert.match(emuSrc, /PROBE PRESETS:/);
  assert.match(emuSrc, /Export Crash Dossier/);
  assert.match(emuSrc, /Inject Custom Probe/);
  assert.match(labFullSrc, /Taint Source/);
  assert.match(labFullSrc, /Export Dossier \(\.json\)/);
  assert.match(labFullSrc, /MITRE EMB3D Kill-Chain Map/);

  const atkRunner = readFileSync(join(appRoot, 'attacks', 'AttackRunner.tsx'), 'utf8');
  const atkScenarios = readFileSync(join(appRoot, 'attacks', 'scenarios.ts'), 'utf8');
  assert.match(atkRunner, /Deep Zero-Day \+ Fuzz Campaign/);
  assert.match(atkRunner, /\/v1\/ops\/zero-day\/hunt/);
  assert.match(atkScenarios, /elf-stack-canary/);
  assert.match(atkScenarios, /ipc-handle-uaf/);
  assert.match(atkScenarios, /jtag-debug-unlock/);
  assert.match(usbSrc, /\/v1\/ops\/zero-day\/fleet/);
  assert.match(usbSrc, /Sweep Fleet/);
  assert.match(usbSrc, /\/reports\?deviceId=/);

  const reportsSrc = readFileSync(join(appRoot, 'reports', 'Reports.tsx'), 'utf8');
  assert.match(reportsSrc, /\/v1\/ops\/reports\/dossier/);
  assert.match(reportsSrc, /CONFIRMED CVEs/);
  assert.match(reportsSrc, /EXECUTED TESTS/);
  assert.match(reportsSrc, /CycloneDX VEX 1\.5/);
  assert.match(reportsSrc, /CveVerifyPanel/);
  assert.match(atkRunner, /\/v1\/ops\/device-tests\/record/);
  assert.match(atkRunner, /SENTINELFORGE ATTACK AUTOMATION TERMINAL/);
  assert.match(labFullSrc, /\/v1\/ops\/device-tests\/record/);
  assert.ok(existsSync(join(appRoot, 'components', 'ProcessBanner.tsx')));
  assert.ok(existsSync(join(appRoot, 'components', 'CveVerifyPanel.tsx')));
  assert.ok(existsSync(join(appRoot, '..', '..', '..', '.agents', 'addyosmani-skills', 'skills', 'frontend-ui-engineering', 'SKILL.md')));
  const copilotSrc = readFileSync(join(appRoot, 'CopilotPanel.tsx'), 'utf8');
  assert.match(copilotSrc, /SECTION HELP CENTER/);
  assert.match(copilotSrc, /zero-day-deep-hunt/);

  const twin3d = readFileSync(join(appRoot, 'components', 'HardwareTwin3DCanvas.tsx'), 'utf8');
  assert.match(twin3d, /\{!hybridOverlay && !glbReady && renderedModel\}/);
  const libAuth = readFileSync(join(appRoot, 'lib', 'auth.ts'), 'utf8');
  assert.match(libAuth, /\/api\/proxy/);
});

test('Deep SSR Hydration hardening: useHydrated, zero ssr:false Suspense bailouts, and deterministic JSX renders', () => {
  const hydratedSrc = readFileSync(join(appRoot, 'lib', 'useHydrated.ts'), 'utf8');
  assert.match(hydratedSrc, /useSyncExternalStore/);
  assert.match(hydratedSrc, /getServerSnapshot\s*=\s*\(\)\s*=>\s*false/);
  assert.match(hydratedSrc, /getClientSnapshot\s*=\s*\(\)\s*=>\s*true/);

  const bailoutFiles = [];
  for (const file of walkTsx(appRoot)) {
    const src = readFileSync(file, 'utf8');
    if (/dynamic\([^)]*ssr:\s*false/.test(src)) {
      bailoutFiles.push(file);
    }
  }
  assert.deepEqual(bailoutFiles, [], `Found Suspense ssr:false bailouts that lag hydration: ${bailoutFiles.join(', ')}`);

  for (const rel of [
    'HeroClient.tsx',
    'StoryStage.tsx',
    'ScrollProgress.tsx',
    'auth/AuthVideoStage.tsx',
    'components/Interactive3DModelStage.tsx',
    'reports/Reports.tsx',
  ]) {
    const src = readFileSync(join(appRoot, rel), 'utf8');
    assert.match(src, /useHydrated/, `${rel} must gate client-only visuals with useHydrated`);
  }

  const reportsSrc = readFileSync(join(appRoot, 'reports', 'Reports.tsx'), 'utf8');
  assert.doesNotMatch(
    reportsSrc,
    /<p className="sf-print-meta">[\s\S]*?Date\.now\(\)/,
    'Reports print masthead must never interpolate raw Date.now() directly during SSR render',
  );
  assert.match(reportsSrc, /generatedAt \? `Generated \$\{generatedAt\}` : 'Live Audit Record'/);

  const threatSrc = readFileSync(join(appRoot, 'dashboard', 'ThreatMonitor.tsx'), 'utf8');
  const menuSrc = readFileSync(join(appRoot, 'MenuOverlay.tsx'), 'utf8');
  assert.match(threatSrc, /initial=\{reduced \? false : \{ opacity: 0, y: -8 \}\}/);
  assert.match(menuSrc, /initial=\{reduced \? false : \{ opacity: 0 \}\}/);

  const navSrc = readFileSync(join(appRoot, 'Nav.tsx'), 'utf8');
  assert.doesNotMatch(navSrc, /className="sf-clock"[^>]*suppressHydrationWarning/);

  // Ensure every page/component file avoids dangerouslySetInnerHTML and render-time Date.now()
  const unsafeHtmlFiles = [];
  const directClockInRenderFiles = [];
  for (const file of walkTsx(appRoot)) {
    if (!file.endsWith('.tsx')) continue;
    const src = readFileSync(file, 'utf8');
    if (/dangerouslySetInnerHTML/.test(src)) {
      unsafeHtmlFiles.push(file);
    }
    // Detect unguarded Date.now() / toLocale* inside JSX markup lines (excluding JS `${...}` template strings)
    const jsxClockLine = src.split(/\r?\n/).some((line) => {
      if (line.includes('${')) return false;
      const hasJsx = /<[A-Za-z][^>]*>|>\s*[^<]*\{/.test(line);
      return hasJsx && /(?<!\$)\{[^}]*\b(?:Date\.now\(\)|new Date\(\)\.toLocale)/.test(line);
    });
    if (jsxClockLine) {
      directClockInRenderFiles.push(file);
    }
  }
  assert.deepEqual(unsafeHtmlFiles, [], `Avoid dangerouslySetInnerHTML in app TSX: ${unsafeHtmlFiles.join(', ')}`);
  assert.deepEqual(
    directClockInRenderFiles,
    [],
    `Found direct time/locale interpolation in JSX render output: ${directClockInRenderFiles.join(', ')}`,
  );
});
