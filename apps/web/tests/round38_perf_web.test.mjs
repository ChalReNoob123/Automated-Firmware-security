import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (rel) => fs.readFileSync(path.join(webDir, rel), 'utf8');

test('production web tier caches immutable assets, images and compresses/mangles client bundles', () => {
  const cfg = read('next.config.js');
  assert.match(cfg, /source:\s*'\/_next\/static\/:path\*'/);
  assert.match(cfg, /max-age=31536000,\s*immutable/);
  assert.match(cfg, /productionBrowserSourceMaps:\s*false/);
  assert.match(cfg, /optimizePackageImports:\s*\[[^\]]*'framer-motion'[^\]]*'three'/s);
  assert.match(cfg, /formats:\s*\['image\/avif',\s*'image\/webp'\]/);
  assert.match(cfg, /removeConsole:\s*\{\s*exclude:\s*\['error',\s*'warn'\]\s*\}/);
  assert.match(cfg, /compress:\s*true/);
  assert.match(cfg, /poweredByHeader:\s*false/);
});

test('heavy web surfaces stay lazily split, memoized, and visibility-aware', () => {
  // StoryScene (WebGL) is loaded async; DeviceBenchModel stays memoized so log
  // ticks in the Device Lab never repaint the SVG bench.
  const story = read('app/StoryStage.tsx');
  assert.match(story, /dynamic\(\(\) => import\('\.\/StoryScene'\)\)/);
  const model = read('app/lab/DeviceBenchModel.tsx');
  assert.match(model, /export const DeviceBenchModel = memo\(/);
  const lab = read('app/lab/AndroidLab.tsx');
  assert.match(lab, /document\.visibilityState === 'visible'/);
  // Render-blocking font fetches are avoided: system font stack only.
  const css = read('app/cinematic.css');
  assert.doesNotMatch(css, /@import\s+url\(/);
});
