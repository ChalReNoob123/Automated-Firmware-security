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
  'ui-neural-core.glb',
  'ui-lock-vault.glb',
  'ui-packet-pulse.glb',
];

test('all 12 chamfered & textured binary glTF 2.0 (.glb) assets pass header and PBR validation', () => {
  for (const name of EXPECTED_GLBS) {
    const file = path.join(modelsDir, name);
    assert.ok(fs.existsSync(file), `Missing .glb asset: ${name}`);
    const buf = fs.readFileSync(file);
    assert.ok(buf.length > 10_000, `${name} unexpectedly small (${buf.length} bytes)`);
    assert.equal(buf.toString('ascii', 0, 4), 'glTF', `${name} missing glTF magic bytes`);
    assert.equal(buf.readUInt32LE(4), 2, `${name} must be glTF version 2`);
    assert.equal(buf.readUInt32LE(8), buf.length, `${name} header length mismatch`);

    // Validate glTF JSON chunk carries PBR textures + clearcoat on hardware/lock assets
    const jsonLen = buf.readUInt32LE(12);
    const json = JSON.parse(buf.subarray(20, 20 + jsonLen).toString('utf8'));
    assert.ok(Array.isArray(json.textures) && json.textures.length >= 1, `${name} missing embedded PBR texture`);
    assert.ok(Array.isArray(json.extensionsUsed) && json.extensionsUsed.includes('KHR_materials_clearcoat'), `${name} missing KHR_materials_clearcoat`);
  }
});

test('gltfCache, threeEnv PMREM cache, BlenderUiElement (6 widgets + slot cap), and HardwareTwin3DCanvas share cached PBR assets', () => {
  const cacheSrc = fs.readFileSync(path.join(appDir, 'lib', 'gltfCache.ts'), 'utf8');
  assert.match(cacheSrc, /GLTFLoader/);
  assert.match(cacheSrc, /gltfPromiseCache/);
  assert.match(cacheSrc, /cloneGltfScene/);

  const envSrc = fs.readFileSync(path.join(appDir, 'lib', 'threeEnv.ts'), 'utf8');
  assert.match(envSrc, /pmremCache = new WeakMap/);
  assert.match(envSrc, /getCachedRoomEnv/);

  const uiSrc = fs.readFileSync(path.join(appDir, 'components', 'BlenderUiElement.tsx'), 'utf8');
  assert.match(uiSrc, /ui-shield-beacon\.glb/);
  assert.match(uiSrc, /ui-radar-gyro\.glb/);
  assert.match(uiSrc, /ui-status-orb\.glb/);
  assert.match(uiSrc, /ui-neural-core\.glb/);
  assert.match(uiSrc, /ui-lock-vault\.glb/);
  assert.match(uiSrc, /ui-packet-pulse\.glb/);
  assert.match(uiSrc, /MAX_ACTIVE_UI_CANVASES/);
  assert.match(uiSrc, /IntersectionObserver/);
  assert.match(uiSrc, /visibilitychange/);
  assert.match(uiSrc, /ACESFilmicToneMapping/);

  const twinSrc = fs.readFileSync(path.join(appDir, 'components', 'HardwareTwin3DCanvas.tsx'), 'utf8');
  assert.match(twinSrc, /loadCachedGltf/);
  assert.match(twinSrc, /const \[glbReady, setGlbReady\] = useState\(false\)/);
  assert.match(twinSrc, /ACESFilmicToneMapping/);
  assert.match(twinSrc, /SRGBColorSpace/);
});

test('ML reporting dashboard covers SSE alerts, real-time scanner, model card provenance, 3D UI gallery, and pipeline wiring', () => {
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

  const intakeSrc = fs.readFileSync(path.join(appDir, 'FirmwareIntake.tsx'), 'utf8');
  assert.match(intakeSrc, /mlReport/);
  assert.match(intakeSrc, /packet-pulse/);
});
