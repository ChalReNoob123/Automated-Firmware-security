import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, '..', 'app');
const read = (rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

test('Sidebar bottom dock presents a calm hierarchy with accessible, readable operator controls', () => {
  const nav = read('Nav.tsx');
  const css = read('cinematic.css');

  // Structure: status readout -> shared tools -> audio/haptics cue -> operator card
  assert.match(nav, /className="sf-dock-status"/);
  assert.match(nav, /className="sf-dock-status-row"/);
  assert.match(nav, /className="sf-live-ops-row"/);
  assert.match(nav, /className="sf-live-ops-meter"/);
  assert.match(nav, /role="group"[\s\S]*?aria-label="Workspace tools"/);
  assert.match(nav, /sf-dock-tool-icon/);
  assert.match(nav, /sf-dock-quiet-icon/);
  assert.match(nav, /className="sf-signout-btn"[\s\S]*?aria-label="Sign out"/);

  // Collapsed rail still exposes every control (icon-only tools + audio + mini readiness)
  assert.match(nav, /sf-live-ops-pill--mini/);
  assert.match(nav, /compact=\{collapsed\}/);
  assert.doesNotMatch(
    nav,
    /\{!collapsed && \(\s*<button\s+type="button"\s+className="sf-dock-quiet-haptic"/,
    'Audio & haptics control must remain reachable on the collapsed rail',
  );

  // Human-scale sans typography instead of instrument-spec mono micro caps
  assert.match(css, /\.sf-session-card \.sf-user-chip \{[\s\S]*?font-family: var\(--font-sans\)[\s\S]*?text-overflow: ellipsis/);
  assert.match(css, /\.sf-live-ops-pill \{[\s\S]*?font-family: var\(--font-sans\)[\s\S]*?text-transform: none/);
  assert.match(css, /\.sf-dock-tool-btn \{[\s\S]*?font-family: var\(--font-sans\)/);
  assert.match(css, /\.sf-dock-quiet-haptic \{[\s\S]*?font-family: var\(--font-sans\)/);
  assert.match(css, /\.sf-nav-collapsed \.sf-dock-quiet-haptic \{[\s\S]*?width: 40px/);
  assert.match(css, /\.sf-live-ops-pill--mini \{[\s\S]*?width: 40px/);

  // Legacy stacked micro-box CSS is gone
  for (const dead of ['sf-dock-audio-bar', 'sf-dock-status-bar', 'sf-dock-telemetry-split', 'sf-audio-live', 'sf-nav-module-badge']) {
    assert.ok(!css.includes(dead), `dead dock selector ${dead} should be pruned`);
  }
});

test('Dock timers, polling and pointer spotlight are visibility-aware and frame-batched', () => {
  const nav = read('Nav.tsx');

  // API + ops polling only hold timers while the tab is visible and never overlap in-flight requests
  assert.match(nav, /let inFlight = false;/);
  assert.match(nav, /if \(!live \|\| inFlight \|\| document\.visibilityState !== 'visible'\) return;/);
  assert.match(nav, /window\.clearInterval\(timer\);\s*timer = 0;\s*if \(document\.visibilityState !== 'visible'\) return;/);

  // Clock is a wall-clock aligned self-scheduling timeout that stops when hidden/collapsed
  assert.match(nav, /if \(compact\) return;/);
  assert.match(nav, /timer = window\.setTimeout\(tick, 1000 - \(now\.getTime\(\) % 1000\) \+ 16\);/);
  assert.match(nav, /if \(document\.visibilityState === 'visible'\) tick\(\);/);

  // Nav scroll state only commits on threshold crossings; spotlight writes are coalesced to rAF
  assert.match(nav, /if \(next === last\) return;/);
  assert.match(nav, /if \(!raf\) raf = requestAnimationFrame\(flush\);/);
  assert.match(nav, /cancelAnimationFrame\(raf\)/);
});
