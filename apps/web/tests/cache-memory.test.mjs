import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = join(dirname(fileURLToPath(import.meta.url)), '..', 'app');

test('multi-tier LRU cacheMemory module is wired cleanly across API, canvas bakes, and Nav prefetching', () => {
  const cacheSrc = readFileSync(join(appRoot, 'lib', 'cacheMemory.ts'), 'utf8');
  assert.match(cacheSrc, /class MemoryLRU/);
  assert.match(cacheSrc, /invalidatePrefix/);
  assert.match(cacheSrc, /enforceBudget/);
  assert.match(cacheSrc, /dedupeInflight/);
  assert.match(cacheSrc, /apiCache/);
  assert.match(cacheSrc, /canvasBakeCache/);
  assert.match(cacheSrc, /getAllCacheStats/);
  assert.doesNotMatch(cacheSrc, /hdr-textures/);

  const authSrc = readFileSync(join(appRoot, 'lib', 'auth.ts'), 'utf8');
  assert.match(authSrc, /apiCache\.get\(cacheKey\)/);
  assert.match(authSrc, /apiCache\.invalidatePrefix/);
  assert.match(authSrc, /dedupeInflight/);
  assert.match(authSrc, /warmApiRoute/);

  const navSrc = readFileSync(join(appRoot, 'Nav.tsx'), 'utf8');
  assert.match(navSrc, /warmApiRoute/);
  assert.match(navSrc, /router\.prefetch/);

  const artSrc = readFileSync(join(appRoot, 'ArtPanel.tsx'), 'utf8');
  assert.match(artSrc, /canvasBakeCache/);
  const fluidSrc = readFileSync(join(appRoot, 'FluidScene.tsx'), 'utf8');
  assert.match(fluidSrc, /canvasBakeCache/);
  const pcSrc = readFileSync(join(appRoot, 'canvases', 'PageCanvas.tsx'), 'utf8');
  assert.match(pcSrc, /canvasBakeCache/);
});
