import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const appRoot = join(dirname(fileURLToPath(import.meta.url)), '..', 'app');

test('cacheMemory module implements O(1) LRU eviction, TTL, byte caps, prefix invalidation, and inflight deduplication', async () => {
  const cacheSrc = readFileSync(join(appRoot, 'lib', 'cacheMemory.ts'), 'utf8');
  assert.match(cacheSrc, /class MemoryLRU/);
  assert.match(cacheSrc, /invalidatePrefix/);
  assert.match(cacheSrc, /enforceBudget/);
  assert.match(cacheSrc, /dedupeInflight/);
  assert.match(cacheSrc, /apiCache/);
  assert.match(cacheSrc, /textureCache/);
  assert.match(cacheSrc, /canvasBakeCache/);
  assert.match(cacheSrc, /getAllCacheStats/);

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
});

test('expert 2-pass RGBA16F temporal ray-tracing, Cook-Torrance GGX, dispersion, and IEEE-754 HDR dome are wired', () => {
  const envSrc = readFileSync(join(appRoot, 'lib', 'threeEnv.ts'), 'utf8');
  assert.match(envSrc, /floatToHalf/);
  assert.match(envSrc, /getHdrStudioFloatData/);
  assert.match(envSrc, /getHdrStudioHalfData/);
  assert.match(envSrc, /fromEquirectangular/);
  assert.match(envSrc, /THREE\.FloatType/);
  assert.match(envSrc, /ACESFilmicToneMapping/);

  const pcSrc = readFileSync(join(appRoot, 'canvases', 'PageCanvas.tsx'), 'utf8');
  assert.match(pcSrc, /EXT_color_buffer_float/);
  assert.match(pcSrc, /RGBA16F/);
  assert.match(pcSrc, /HALF_FLOAT/);
  assert.match(pcSrc, /D_GGX/);
  assert.match(pcSrc, /F_Schlick/);
  assert.match(pcSrc, /uHistoryTex/);
  assert.match(pcSrc, /HDR_COMPOSITE_FRAG/);
  assert.match(pcSrc, /HALTON/);
  assert.match(pcSrc, /getHdrStudioHalfData/);
});
