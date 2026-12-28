import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');
const appDir = path.join(webRoot, 'app');

const readAppFile = (rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

const EXPECTED_ROUTES = [
  '/',
  '/dashboard',
  '/intake',
  '/telemetry',
  '/devices',
  '/lab',
  '/emulator',
  '/attacks',
  '/audit',
  '/radar',
  '/reports',
  '/ml',
  '/defense',
  '/copilot',
  '/account',
];

test('helpGuides covers all 15 routes with complete SectionHelpEntry fields and path matching', async () => {
  const { HELP_GUIDES, getHelpGuideForPath } = await import('../app/lib/helpGuides.ts');
  assert.equal(HELP_GUIDES.length, 15);
  const paths = HELP_GUIDES.map((g) => g.path);
  assert.deepEqual(paths, EXPECTED_ROUTES);

  for (const entry of HELP_GUIDES) {
    assert.ok(entry.title && entry.title.length >= 3, `Missing title for ${entry.path}`);
    assert.ok(entry.badge && entry.badge.length >= 2, `Missing badge for ${entry.path}`);
    assert.ok(entry.purpose && entry.purpose.length >= 20, `Missing purpose for ${entry.path}`);
    assert.ok(Array.isArray(entry.efficientWorkflow) && entry.efficientWorkflow.length >= 3, `Missing workflow steps for ${entry.path}`);
    assert.ok(entry.keyInputs && entry.keyInputs.length >= 10, `Missing keyInputs for ${entry.path}`);
    assert.ok(entry.outputsAndNextStep && entry.outputsAndNextStep.length >= 10, `Missing outputsAndNextStep for ${entry.path}`);
  }

  assert.equal(getHelpGuideForPath('/telemetry').path, '/telemetry');
  assert.equal(getHelpGuideForPath('/radar/').path, '/radar');
  assert.equal(getHelpGuideForPath('/findings/abc-123').path, '/dashboard');
  assert.equal(getHelpGuideForPath('/unknown-route').path, '/');
});

test('useFrameTelemetry enforces fixed 120-sample circular buffer, 4Hz updates, visibility reset & null heap fallback', () => {
  const src = readAppFile('lib/useFrameTelemetry.ts');
  assert.match(src, /export const MAX_SAMPLES = 120/);
  assert.match(src, /export const TELEMETRY_CADENCE_MS = 250/);
  assert.match(src, /new Float64Array\(/);
  assert.match(src, /getAllCacheStats\(\)/);
  assert.match(src, /Math\.min\(240,\s*Math\.max\(0,/);
  assert.match(src, /document\.visibilityState !== 'visible'/);
  assert.match(src, /lastTs = null/);
  assert.match(src, /heapUsedMb:\s*null/);
  assert.match(src, /p50/);
  assert.match(src, /p95/);
  assert.match(src, /droppedFrames/);
  assert.match(src, /9\.5\s*:\s*16\.7/);
});

test('PerfHud & HelpDrawer meet WCAG 2.2 AA dialog, focus management, and cache flush requirements', () => {
  const perfHud = readAppFile('components/PerfHud.tsx');
  assert.match(perfHud, /useFrameTelemetry\(open\)/);
  assert.match(perfHud, /Browser N\/A/);
  assert.match(perfHud, /Flush UI Cache/);
  assert.match(perfHud, /apiCache\.clear\(\)/);
  assert.match(perfHud, /canvasBakeCache\.clear\(\)/);
  assert.match(perfHud, /e\.key === 'Escape'/);

  const helpDrawer = readAppFile('components/HelpDrawer.tsx');
  assert.match(helpDrawer, /role="dialog"/);
  assert.match(helpDrawer, /aria-modal="true"/);
  assert.match(helpDrawer, /e\.key === 'Escape'/);
  assert.match(helpDrawer, /usePathname\(\)/);
  assert.match(helpDrawer, /startTransition/);
  assert.match(helpDrawer, /prevFocusRef\.current/);
  assert.match(helpDrawer, /opener\.focus\(\)/);
  assert.match(helpDrawer, /Jump to Copilot for Guided Automation/);

  const menuOverlay = readAppFile('MenuOverlay.tsx');
  assert.match(menuOverlay, /role="dialog"/);
  assert.match(menuOverlay, /aria-modal="true"/);
  assert.match(menuOverlay, /e\.key === 'Escape'/);
  assert.match(menuOverlay, /prevFocusRef\.current/);
  for (const r of EXPECTED_ROUTES) {
    assert.ok(menuOverlay.includes(`'${r}'`), `MenuOverlay missing route ${r}`);
  }
});

test('Nav, MenuOverlay & RouteCurtain align across all 15 routes and gate /v1/ops/* polling strictly on signedIn + visible', () => {
  const nav = readAppFile('Nav.tsx');
  const curtain = readAppFile('RouteCurtain.tsx');

  for (const r of EXPECTED_ROUTES) {
    assert.ok(nav.includes(`'${r}'`), `Nav missing route ${r}`);
    assert.ok(curtain.includes(`'${r}'`), `RouteCurtain missing route ${r}`);
  }

  assert.match(nav, /sf-nav-spine/);
  assert.doesNotMatch(nav, /sf-nav-module-badge/);
  assert.match(nav, /sf-dock-tools-clean/);
  assert.match(nav, /\/attacks\/playbooks/);
  assert.match(nav, /HelpDrawer/);
  assert.match(nav, /PerfHud/);
  assert.match(nav, /e\.key === '\?'/);
  assert.match(nav, /e\.key === 'F1'/);
  assert.match(nav, /if \(!signedIn\)/);
  assert.match(nav, /document\.visibilityState !== 'visible'/);
  assert.match(nav, /\/v1\/ops\/load-balancer\/status/);
  assert.match(nav, /\/v1\/ops\/self-scan\/status/);
});

test('ProcessBanner supports optional inputsLabel/outputsLabel and is mounted across all 7 newly instrumented views', () => {
  const banner = readAppFile('components/ProcessBanner.tsx');
  assert.match(banner, /inputsLabel\?: string/);
  assert.match(banner, /outputsLabel\?: string/);
  assert.match(banner, /aria-expanded=\{expanded\}/);
  assert.match(banner, /aria-controls=\{detailsId\}/);

  const views = [
    'ProveSection.tsx',
    'dashboard/Dashboard.tsx',
    'FirmwareIntake.tsx',
    'telemetry/page.tsx',
    'audit/AuditConsole.tsx',
    'account/AccountClient.tsx',
    'findings/[id]/FindingDetail.tsx',
  ];

  for (const view of views) {
    const src = readAppFile(view);
    assert.match(src, /import ProcessBanner from/, `${view} must import ProcessBanner`);
    assert.match(src, /<ProcessBanner|accountProcessBanner|findingBanner/, `${view} must mount ProcessBanner`);
  }

  const intake = readAppFile('FirmwareIntake.tsx');
  assert.match(intake, /zeroDayHeuristics/);
  assert.match(intake, /processTrace/);

  const dash = readAppFile('dashboard/Dashboard.tsx');
  assert.match(dash, /\/telemetry/);
  assert.match(dash, /Self-Scanner/);
});

test('GPU-composited animations, 120fps PageCanvas dt physics, accessibility & print CSS rules are present', () => {
  const dash = readAppFile('dashboard/Dashboard.tsx');
  assert.match(dash, /scaleX:\s*0/);
  assert.match(dash, /scaleX:\s*it\.value\s*\/\s*max/);
  assert.match(dash, /transformOrigin:\s*'left'/);
  assert.doesNotMatch(dash, /animate=\{\{\s*width:/);

  const canvas = readAppFile('canvases/PageCanvas.tsx');
  assert.match(canvas, /useQuality\(\)/);
  assert.match(canvas, /dtFactor/);
  assert.match(canvas, /IntersectionObserver/);
  assert.match(canvas, /visibilitychange/);
  assert.match(canvas, /quality\.tier === 'ultra' \|\| quality\.tier === 'high'/);

  const css = readAppFile('cinematic.css');
  assert.match(css, /@media print\s*\{/);
  assert.match(css, /\.sf-perf-hud/);
  assert.match(css, /\.sf-help-drawer/);
  assert.match(css, /content-visibility:\s*auto/);
  assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
  assert.match(css, /\.sf-skip-link/);
  assert.match(css, /sf-print-masthead/);
  assert.match(css, /@page\s*\{/);
});

test('Dedicated module guide pages, ManualCommandPanel, and executive PDF/HTML dossier exports exist', () => {
  const guidePages = [
    'attacks/playbooks/page.tsx',
    'intake/guide/page.tsx',
    'devices/guide/page.tsx',
    'lab/guide/page.tsx',
    'emulator/guide/page.tsx',
    'audit/guide/page.tsx',
    'radar/guide/page.tsx',
    'copilot/guide/page.tsx',
    'telemetry/guide/page.tsx',
    'reports/guide/page.tsx',
  ];
  for (const rel of guidePages) {
    assert.ok(fs.existsSync(path.join(appDir, rel)), `Missing dedicated module guide route ${rel}`);
  }
  const cmds = readAppFile('lib/manualCommands.ts');
  assert.match(cmds, /MODULE_GUIDES/);
  assert.match(cmds, /\/v1\/ops\/zero-day\/hunt/);
  assert.match(cmds, /\/v1\/firmware/);
  assert.match(cmds, /\/v1\/copilot\/automate/);

  const rep = readAppFile('reports/Reports.tsx');
  assert.match(rep, /toPrintHtmlDossier/);
  assert.match(rep, /sf-print-masthead/);
  assert.match(rep, /Print HTML Dossier/);
});

test('MultiPageWorkspace partitions dense workspaces into URL-synced accessible internal sub-pages', () => {
  const mp = readAppFile('components/MultiPageWorkspace.tsx');
  assert.match(mp, /role="tablist"/);
  assert.match(mp, /role="tab"/);
  assert.match(mp, /role="tabpanel"/);
  assert.match(mp, /aria-orientation/);
  assert.match(mp, /e\.key === 'ArrowRight'/);
  assert.match(mp, /e\.key === 'ArrowLeft'/);
  assert.match(mp, /e\.key === 'Home'/);
  assert.match(mp, /e\.key === 'End'/);
  assert.match(mp, /popstate/);
  assert.match(mp, /RenderBoundary/);
  assert.match(mp, /Copy View Link/);
  assert.match(mp, /Sidebar Index/);
  assert.match(mp, /Page Index/);
  assert.match(mp, /sf_mp_layout_v1/);
  assert.match(mp, /sf-mp-index-grid/);
  assert.match(mp, /queryParam = 'view'/);
  assert.match(mp, /window\.history\.replaceState/);
  assert.match(mp, /sf-print-all-pages/);
  assert.match(mp, /Single Page View/);

  const css = readAppFile('cinematic.css');
  assert.match(css, /\.sf-mp-bar/);
  assert.match(css, /\.sf-mp-layout-sidebar/);
  assert.match(css, /\.sf-mp-breadcrumb/);
  assert.match(css, /\.sf-mp-kpi/);
  assert.match(css, /\.sf-mp-index-grid/);
  assert.match(css, /\.sf-mp-tab\.active/);
  assert.match(css, /\.sf-print-all-pages\s*\{/);

  const consumers = [
    { file: 'dashboard/Dashboard.tsx', ids: ['overview', 'hardware', 'throughput', 'analytics', 'intake'] },
    { file: 'reports/Reports.tsx', ids: ['simulations', 'cves', 'findings', 'commands'] },
    { file: 'dashboard/ThreatMonitor.tsx', ids: ['siem', 'watchdog', 'balancer', 'cli'] },
    { file: 'FirmwareIntake.tsx', ids: ['upload', 'intelligence', 'zeroday', 'cli'] },
    { file: 'CopilotPanel.tsx', ids: ['scan', 'playbooks', 'console', 'guides'] },
    { file: 'attacks/AttackRunner.tsx', ids: ['campaign', 'hunt', 'matrix', 'cli'] },
    { file: 'EmulatorPanel.tsx', ids: ['console', 'fuzzer', 'snapshots', 'verify'] },
    { file: 'radar/RadarClient.tsx', ids: ['cve-check', 'nvd-radar', 'patch-proof', 'cli'] },
    { file: 'audit/AuditConsole.tsx', ids: ['endpoint', 'network', 'cli'] },
    { file: 'UsbConnector.tsx', ids: ['buses', 'fleet', 'manual', 'cve'] },
    { file: 'account/AccountClient.tsx', ids: ['credentials', 'teammates', 'sessions'] },
    { file: 'lab/AndroidLab.tsx', ids: ['targets', 'screen', 'zeroday', 'log', 'adb', 'snaps', 'sec', 'cli'] },
    { file: 'findings/[id]/FindingDetail.tsx', ids: ['arithmetic', 'timeline', 'reasoning', 'repro'] },
  ];

  for (const { file, ids } of consumers) {
    const src = readAppFile(file);
    assert.match(src, /import MultiPageWorkspace from/, `${file} must import MultiPageWorkspace`);
    assert.match(src, /<MultiPageWorkspace/, `${file} must mount MultiPageWorkspace`);
    for (const id of ids) {
      assert.match(src, new RegExp(`id:\\s*'${id}'`), `${file} missing sub-page id '${id}'`);
    }
  }

  assert.match(mp, /sf-mp-active-pill/);
  assert.match(mp, /sf-mp-page-dot/);
  assert.match(readAppFile('dashboard/page.tsx'), /<Dashboard \/>/);
  assert.doesNotMatch(readAppFile('dashboard/page.tsx'), /<FirmwareIntake \/>/);
  assert.match(readAppFile('audit/AuditConsole.tsx'), /sf-field-label/);
  assert.match(readAppFile('canvases/PageCanvas.tsx'), /Isometric 3D Wireframe Polyhedron/);

  const curtain = readAppFile('RouteCurtain.tsx');
  assert.match(curtain, /sf-curtain-ring-outer/);

  const footer = readAppFile('Footer.tsx');
  assert.match(footer, /FOOTER_GUIDE_LINKS/);
  assert.match(footer, /60 Adversary Scenarios/);
  assert.match(footer, /sf-footer-metrics/);
  assert.match(footer, /sf-footer-top-link/);

  assert.match(readAppFile('reports/Reports.tsx'), /printAll/);
  assert.match(readAppFile('lab/AndroidLab.tsx'), /defaultLayout="sidebar"/);

  const dynClient = readAppFile('lib/dynamicRuntime.ts');
  assert.match(dynClient, /fetchDynamicAttackCatalog/);
  assert.match(dynClient, /runDynamicAttackBatch/);
  assert.match(readAppFile('attacks/AttackRunner.tsx'), /executeDynamicEngineBatch/);
  assert.match(css, /--sf-text-primary/);
  assert.match(css, /\.sf-prose/);

  const rootReadme = fs.readFileSync(path.resolve(webRoot, '..', '..', 'README.md'), 'utf8');
  assert.match(rootReadme, /dynamicAttackEngine\.ts/);
  assert.match(rootReadme, /dynamicPostureEngine\.ts/);
  assert.match(rootReadme, /48/);
  assert.doesNotMatch(rootReadme, /Spatial XR Blocks \(\/xr\)/);

  const dashSrc = readAppFile('dashboard/Dashboard.tsx');
  assert.match(dashSrc, /fetchDynamicPostureAdvisor/);
  const advisorSrc = readAppFile('lib/dynamicWorkspaceAdvisor.ts');
  assert.match(advisorSrc, /\/v1\/ops\/posture\/live-recommendations/);

  const uiSrc = readAppFile('components/ui.tsx');
  assert.match(uiSrc, /glowRectCache = new WeakMap/);
  assert.match(uiSrc, /requestAnimationFrame/);
  const storyScene = readAppFile('StoryScene.tsx');
  assert.match(storyScene, /CRYSTAL_F/);
  const storyStage = readAppFile('StoryStage.tsx');
  assert.match(storyStage, /sf-spatial-brackets/);
  const menuSrc = readAppFile('MenuOverlay.tsx');
  assert.match(menuSrc, /sf-menu-search/);

  const bannerSrc = readAppFile('components/ProcessBanner.tsx');
  assert.match(bannerSrc, /sf-process-head/);
  assert.match(bannerSrc, /sf-process-engines/);
  assert.match(bannerSrc, /sf-process-summary/);
});

test('Opening sequence: transform-free page fade, transform-proof canvas sizing, preloader-gated WebGL boot, and fast adaptive resolution', () => {
  const css = readAppFile('cinematic.css');
  const pageIn = css.slice(css.indexOf('@keyframes sf-page-in'));
  const pageInBlock = pageIn.slice(0, pageIn.indexOf('}', pageIn.indexOf('to {')) + 1);
  assert.match(css, /\.sf-page, \.sf-fade-in \{ animation: sf-page-in [^}]+ backwards; \}/);
  assert.doesNotMatch(pageInBlock, /perspective|rotateX|translateZ|scale\(/);
  assert.match(pageInBlock, /from \{ opacity: 0; \}/);
  assert.match(pageInBlock, /to \{ opacity: 1; \}/);

  // Landing page must not nest a second fade wrapper inside template.tsx's fade.
  assert.doesNotMatch(readAppFile('page.tsx'), /className="sf-fade-in"/);
  assert.match(readAppFile('template.tsx'), /className="sf-fade-in"/);

  // R3F's default getBoundingClientRect measurement is skewed by ancestor CSS
  // transforms; offsetSize measures true layout pixels so the canvas always
  // spans the full host (no blank strip on the right edge).
  const storyScene = readAppFile('StoryScene.tsx');
  assert.match(storyScene, /resize=\{\{ offsetSize: true \}\}/);
  assert.match(storyScene, /className="sf-story-scene"/);
  assert.match(storyScene, /if \(lit\.current\)/);
  assert.match(css, /@keyframes sf-scene-in\s*\{\s*from \{ opacity: 0; \}\s*to \{ opacity: 1; \}\s*\}/);

  // Heavy WebGL boot waits for the once-per-session preloader exit; repeat
  // visits and reduced-motion open the gate immediately.
  const gate = readAppFile('lib/preloaderGate.ts');
  assert.match(gate, /useSyncExternalStore/);
  assert.match(gate, /hold\(\)/);
  assert.match(gate, /release\(\)/);
  const preloader = readAppFile('Preloader.tsx');
  assert.match(preloader, /preloaderGate\.hold\(\)/);
  assert.match(preloader, /onExitComplete/);
  assert.match(preloader, /preloaderGate\.release\(\)/);
  const storyStage = readAppFile('StoryStage.tsx');
  assert.match(storyStage, /useStorySceneAllowed\(\)/);
  assert.match(storyStage, /hydrated && !reduced && sceneAllowed && <StoryScene \/>/);

  const postFx = readAppFile('post/PostFX.tsx');
  assert.match(postFx, /pf\.frames >= 24/);
  assert.match(postFx, /warmup/);
  assert.match(postFx, /0\.55/);
});
