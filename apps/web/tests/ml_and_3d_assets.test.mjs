import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');
const modelsDir = path.join(webRoot, 'public', 'models');
const appDir = path.join(webRoot, 'app');

const EXPECTED_GLBS = [
  'gateway-pcb.glb',
  'silicon-die.glb',
  'sdr-rf.glb',
  'ecu-glitch.glb',
  'tpm-enclave.glb',
  'fido-uefi.glb',
  'ui-shield-beacon.glb',
  'ui-radar-gyro.glb',
  'ui-status-orb.glb',
];

test('all 9 binary glTF 2.0 (.glb) hardware twin and animated UI assets exist and pass header validation', () => {
  for (const name of EXPECTED_GLBS) {
    const file = path.join(modelsDir, name);
    assert.ok(fs.existsSync(file), `Missing .glb asset: ${name}`);
    const buf = fs.readFileSync(file);
    assert.ok(buf.length > 10_000, `${name} unexpectedly small (${buf.length} bytes)`);
    assert.equal(buf.toString('ascii', 0, 4), 'glTF', `${name} missing glTF magic bytes`);
    assert.equal(buf.readUInt32LE(4), 2, `${name} must be glTF version 2`);
    assert.equal(buf.readUInt32LE(8), buf.length, `${name} header length mismatch`);
  }
});

test('gltfCache, BlenderUiElement, and HardwareTwin3DCanvas share cached PBR assets with state-gated fallback', () => {
  const cacheSrc = fs.readFileSync(path.join(appDir, 'lib', 'gltfCache.ts'), 'utf8');
  assert.match(cacheSrc, /GLTFLoader/);
  assert.match(cacheSrc, /gltfPromiseCache/);
  assert.match(cacheSrc, /cloneGltfScene/);

  const uiSrc = fs.readFileSync(path.join(appDir, 'components', 'BlenderUiElement.tsx'), 'utf8');
  assert.match(uiSrc, /ui-shield-beacon\.glb/);
  assert.match(uiSrc, /ui-radar-gyro\.glb/);
  assert.match(uiSrc, /ui-status-orb\.glb/);
  assert.match(uiSrc, /IntersectionObserver/);
  assert.match(uiSrc, /visibilitychange/);
  assert.match(uiSrc, /ACESFilmicToneMapping/);

  const twinSrc = fs.readFileSync(path.join(appDir, 'components', 'HardwareTwin3DCanvas.tsx'), 'utf8');
  assert.match(twinSrc, /loadCachedGltf/);
  assert.match(twinSrc, /const \[glbReady, setGlbReady\] = useState\(false\)/);
  assert.match(twinSrc, /ACESFilmicToneMapping/);
  assert.match(twinSrc, /SRGBColorSpace/);
});

test('ML reporting dashboard covers SSE alerts, real-time scanner, model card provenance, and 3D UI gallery', () => {
  const pageSrc = fs.readFileSync(path.join(appDir, 'ml', 'page.tsx'), 'utf8');
  assert.match(pageSrc, /MlDashboard/);

  const mlSrc = fs.readFileSync(path.join(appDir, 'ml', 'MlDashboard.tsx'), 'utf8');
  assert.match(mlSrc, /\/v1\/ml\/model-info/);
  assert.match(mlSrc, /\/v1\/ml\/alerts/);
  assert.match(mlSrc, /\/v1\/ml\/alerts\/live/);
  assert.match(mlSrc, /\/v1\/ml\/predict/);
  assert.match(mlSrc, /MultiPageWorkspace/);
  assert.match(mlSrc, /ProcessBanner/);
  assert.match(mlSrc, /BlenderUiElement/);
  assert.match(mlSrc, /HardwareTwin3DCanvas/);
  assert.match(mlSrc, /PROVENANCE DISCLOSURE/);

  const dashSrc = fs.readFileSync(path.join(appDir, 'dashboard', 'Dashboard.tsx'), 'utf8');
  assert.match(dashSrc, /BlenderUiElement/);
  assert.match(dashSrc, /href="\/ml"/);
});
