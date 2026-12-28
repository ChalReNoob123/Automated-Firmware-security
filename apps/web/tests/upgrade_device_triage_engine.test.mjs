import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  DEVICE_KIND_META,
  classifyDeviceItem,
  classifyDeviceName,
  classifyHostDevice,
  pickPrimaryHostDevice,
} from '../app/lab/deviceClassifier.ts';
import { runLocalBinaryTriage, buildIntakeMarkdownReport } from '../app/lib/binaryTriage.ts';
import {
  getRenderEngineSnapshot,
  recordEngineFrameSample,
  reportWebGLContextLoss,
  reportWebGLContextRestore,
  resetRenderEngineForTest,
} from '../app/lib/renderEngine.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webAppDir = path.resolve(__dirname, '../app');
const readAppFile = (rel) => fs.readFileSync(path.join(webAppDir, rel), 'utf8');

test('Device Lab classifies host PnP hardware into the actual bench class instead of defaulting to a phone', () => {
  // Regression: "USB GAMING MOUSE (USB)" used to render a Pixel 8 Pro phone bench.
  assert.equal(classifyHostDevice({ name: 'USB GAMING MOUSE (USB)', busKind: 'usb' }), 'mouse');
  assert.equal(classifyDeviceName('Pixel 8 Pro'), 'phone');
  assert.equal(classifyDeviceName('CH340 USB-SERIAL'), 'serial');
  assert.equal(classifyDeviceName('Sonoff Zigbee Gateway'), 'gateway');
  assert.equal(classifyDeviceName('USB Flash Drive'), 'storage');
  assert.equal(classifyDeviceName('Logitech Webcam C920'), 'camera');
  assert.equal(classifyDeviceName('Mechanical Keyboard'), 'keyboard');
  assert.equal(classifyDeviceName('Xbox Controller'), 'gamepad');
  assert.equal(classifyDeviceName('USB Audio DAC'), 'audio');
  assert.equal(classifyDeviceName('USB Hub'), 'hub');

  // False-positive regressions: generic OS controller names, wired Ethernet NICs,
  // multi-category vendors, and u-blox GNSS (0x1546) must not misclassify.
  assert.equal(classifyHostDevice({ name: 'Realtek Audio Controller' }), 'audio');
  assert.equal(classifyHostDevice({ name: 'Intel Serial IO Host Controller' }), 'serial');
  assert.equal(classifyHostDevice({ name: 'USB Mass Storage Controller' }), 'storage');
  assert.equal(classifyHostDevice({ name: 'Intel Bluetooth Controller' }), 'ble-device');
  assert.equal(classifyHostDevice({ name: 'Realtek PCIe GbE Ethernet Network Adapter' }), 'unknown');
  assert.equal(classifyHostDevice({ name: 'USB-C Dock Audio' }), 'audio');
  assert.equal(classifyHostDevice({ name: 'GitHub Auth Device' }), 'unknown');
  assert.equal(classifyHostDevice({ name: 'USB Composite Device', vid: '0x1546' }), 'unknown');
  assert.equal(classifyHostDevice({ name: 'USB Input Device', vid: '0x046d' }), 'unknown');

  // VID fallback when the Windows friendly name is generic.
  assert.equal(classifyHostDevice({ name: 'USB Composite Device', vid: '0x1a86' }), 'serial');
  assert.equal(classifyHostDevice({ name: 'USB Input Device', vid: '0x1532' }), 'mouse');

  // Bus fallbacks.
  assert.equal(classifyHostDevice({ name: 'Wireless Device', busKind: 'wireless' }), 'wifi-adapter');
  assert.equal(classifyHostDevice({ name: 'Wireless Device', transport: 'ble' }), 'ble-device');

  // Registered org devices use name first, then transport.
  assert.equal(classifyDeviceItem({ name: 'Bench Gateway', transport: 'mqtt' }), 'gateway');
  assert.equal(classifyDeviceItem({ name: 'Probe Board', transport: 'jtag' }), 'serial');
  assert.equal(classifyDeviceItem({ name: 'Unnamed', transport: 'ble' }), 'ble-device');

  // Primary selection prefers real endpoints over hubs and unknown generic rows.
  const primary = pickPrimaryHostDevice([
    { name: 'USB Root Hub', id: 'h' },
    { name: 'USB GAMING MOUSE (USB)', id: 'm' },
    { name: 'USB Composite Device', id: 'u' },
  ]);
  assert.equal(primary?.id, 'm');

  // Every class owns a complete non-phone-shaped bench spec and a drawable model.
  const kinds = Object.keys(DEVICE_KIND_META);
  assert.equal(kinds.length, 14);
  for (const kind of kinds) {
    const meta = DEVICE_KIND_META[kind];
    assert.ok(meta.classLabel.length > 2, `${kind} classLabel`);
    assert.ok(meta.apps.length >= 4, `${kind} apps`);
    assert.ok(meta.bootLines.length >= 3, `${kind} bootLines`);
    assert.ok(meta.benchEvents.length >= 3, `${kind} benchEvents`);
    assert.ok(meta.adbPresets.includes('verify-ota'), `${kind} keeps verify-ota preset`);
    assert.ok(meta.model.length > 0, `${kind} model shape`);
    assert.ok(meta.chassisW > 0 && meta.chassisH > 0, `${kind} chassis`);
  }
  assert.equal(DEVICE_KIND_META.mouse.hasBattery, false);
  assert.equal(DEVICE_KIND_META.mouse.model, 'mouse');
  assert.notEqual(DEVICE_KIND_META.mouse.model, DEVICE_KIND_META.phone.model);

  const lab = readAppFile('lab/AndroidLab.tsx');
  assert.match(lab, /classifyHostDevice/);
  assert.match(lab, /pickPrimaryHostDevice/);
  assert.match(lab, /DeviceBenchModel/);
  assert.match(lab, /DEVICE_KIND_META\[deviceKind\]/);
  assert.match(lab, /profileForKind/);

  const helpers = readAppFile('lab/labHelpers.ts');
  assert.match(helpers, /profileForKind/);
  assert.match(helpers, /deviceKind:/);

  const model = readAppFile('lab/DeviceBenchModel.tsx');
  assert.match(model, /<svg/);
  assert.doesNotMatch(model, /dangerouslySetInnerHTML/);
});

test('Client-side firmware triage detects ELF header, sinks, secrets, daemons and packed entropy', async () => {
  const strings =
    ['OpenSSL 3.0.1 strcpy system gets ', 'pass', 'word=super', 'secret telnetd '].join('') +
    ['-----BEGIN ', 'PRIVATE ', 'KEY----- BusyBox 1.36 httpd'].join('');
  const buf = new Uint8Array(96 + strings.length);
  // ELF64 little-endian AArch64
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf[18] = 0xb7;
  buf[19] = 0x00;
  for (let i = 0; i < strings.length; i++) buf[96 + i] = strings.charCodeAt(i) & 0xff;

  const report = await runLocalBinaryTriage('gateway-fw.bin', buf.buffer);
  assert.match(report.detected.format, /ELF/);
  assert.equal(report.detected.arch, 'AArch64');
  assert.equal(report.detected.bits, 64);
  assert.equal(report.detected.endian, 'LE');
  assert.equal(report.bytes, buf.length);
  assert.equal(report.sha256.length, 64);
  assert.match(report.sha256, /^[0-9a-f]{64}$/);
  assert.ok(report.dangerousSinks.some((s) => s.symbol === 'strcpy'));
  assert.ok(report.dangerousSinks.some((s) => s.symbol === 'gets'));
  assert.ok(report.secretHints.some((s) => s.kind.includes('Private Key')));
  assert.ok(report.serviceHints.includes('telnetd'));
  assert.ok(report.components.some((c) => c.startsWith('OpenSSL')));
  assert.ok(report.flags.some((f) => f.category === 'sink'));
  assert.ok(report.flags.some((f) => f.category === 'secret'));
  assert.ok(report.entropyWindows.length >= 1);

  // Random bytes look packed / encrypted.
  const noise = new Uint8Array(65536);
  for (let i = 0; i < noise.length; i++) noise[i] = (Math.imul(i + 1, 2654435761) >>> 16) & 0xff;
  const packed = await runLocalBinaryTriage('noise.bin', noise.buffer);
  assert.ok(packed.overallEntropy > 7, `entropy was ${packed.overallEntropy}`);
  assert.ok(packed.flags.some((f) => f.category === 'entropy'));

  const md = buildIntakeMarkdownReport({
    fileName: 'gateway-fw.bin',
    version: '2.4.1',
    triage: report,
    run: {
      status: 'done',
      findings: [{ id: 'f1', title: 'Stack overflow in parser', confidence: 'high', priority: 1 }],
      artifacts: {
        hardening: { pie: false, nxStack: true, relro: false, issues: ['No PIE'] },
        sbomComponents: [{ name: 'openssl', version: '3.0.1' }],
      },
    },
  });
  assert.match(md, /# SentinelForge Firmware Intake Report/);
  assert.match(md, /Local Pre-Upload Triage/);
  assert.match(md, /gateway-fw\.bin/);
  assert.match(md, /Stack overflow in parser/);
  assert.match(md, /PIE=false/);

  const intake = readAppFile('FirmwareIntake.tsx');
  assert.match(intake, /runLocalBinaryTriage/);
  assert.match(intake, /buildIntakeMarkdownReport/);
  assert.match(intake, /exportIntakeMd/);
});

test('Adaptive render engine degrades under sustained frame pressure, recovers, and falls back on context loss', () => {
  resetRenderEngineForTest();
  const start = getRenderEngineSnapshot();
  assert.equal(start.degradeLevel, 0);
  assert.equal(start.health, 'optimal');

  // Sustained over-budget frames (>28ms EMA for 24+ samples) step degrade level up.
  let snap = start;
  for (let i = 0; i < 30; i++) snap = recordEngineFrameSample(45);
  assert.ok(snap.degradeLevel >= 1, `expected degrade, got ${snap.degradeLevel}`);
  assert.equal(snap.health, 'degraded');
  assert.ok(snap.targetFrameMs >= 16.6);

  for (let i = 0; i < 24; i++) snap = recordEngineFrameSample(45);
  assert.equal(snap.degradeLevel, 2);
  assert.equal(snap.health, 'fallback');
  assert.equal(snap.activeBackend, 'canvas2d');

  // Hard worst case (3): static safe mode for continued pressure.
  for (let i = 0; i < 24; i++) snap = recordEngineFrameSample(45);
  assert.equal(snap.degradeLevel, 3);
  assert.equal(snap.activeBackend, 'static');

  // Invalid samples are ignored.
  const unchanged = recordEngineFrameSample(Number.NaN);
  assert.equal(unchanged.degradeLevel, snap.degradeLevel);

  // Long run of fast frames allows recovery (hysteresis), never smoking back in.
  for (let i = 0; i < 200; i++) snap = recordEngineFrameSample(2);
  assert.ok(snap.degradeLevel <= 1, `expected recovery, got ${snap.degradeLevel}`);

  // Context loss arms a fallback and repeated losses hard-stop to static.
  resetRenderEngineForTest();
  let lost = reportWebGLContextLoss();
  assert.equal(lost.contextLosses, 1);
  assert.equal(lost.health, 'fallback');
  assert.ok(lost.degradeLevel >= 2);
  lost = reportWebGLContextLoss();
  assert.equal(lost.contextLosses, 2);
  assert.equal(lost.activeBackend, 'static');
  assert.equal(lost.degradeLevel, 3);
  const restored = reportWebGLContextRestore();
  assert.equal(restored.degradeLevel, 2);
  resetRenderEngineForTest();

  // Integration wiring:
  const perfHud = readAppFile('components/PerfHud.tsx');
  assert.match(perfHud, /useRenderEngine\(\)/);
  const pageCanvas = readAppFile('canvases/PageCanvas.tsx');
  assert.match(pageCanvas, /recordEngineFrameSample/);
  assert.match(pageCanvas, /getRenderEngineSnapshot\(\)\.degradeLevel/);
  const threeEnv = readAppFile('lib/threeEnv.ts');
  assert.match(threeEnv, /reportWebGLContextLoss/);
  assert.match(threeEnv, /reportWebGLContextRestore/);
  const quality = readAppFile('quality.ts');
  assert.match(quality, /getRenderEngineSnapshot/);
  assert.match(quality, /engineCap/);
});

test('ManualCommandPanel executes allowlisted commands live instead of copy-only demos', () => {
  const panel = readAppFile('components/ManualCommandPanel.tsx');
  assert.match(panel, /RUNNABLE_COMMANDS/);
  assert.match(panel, /runLiveCommand/);
  assert.match(panel, /Run Live/);
  assert.match(panel, /role=\{res\.ok \? 'status' : 'alert'\}/);
  assert.match(panel, /HOST SHELL ONLY/);

  const runnable = readAppFile('lib/runnableCommands.ts');
  for (const id of [
    'atk-fuzz',
    'atk-hunt',
    'atk-record',
    'int-run',
    'dev-probe',
    'dev-register',
    'emu-boot',
    'aud-ep',
    'rad-verify',
    'rad-check',
    'cop-scan',
    'cop-triage',
    'tel-verify',
    'tel-lb',
    'rep-dossier',
  ]) {
    assert.ok(runnable.includes(`'${id}'`), `missing runnable command ${id}`);
  }
  assert.match(runnable, /\/v1\/ops\/zero-day\/hunt/);
  assert.match(runnable, /\/v1\/ops\/device-tests\/record/);
  assert.match(runnable, /\/v1\/emulator\/sessions/);
  assert.match(runnable, /\/v1\/ops\/pentest\/run/);
  assert.match(runnable, /\/v1\/copilot\/automate/);
  assert.match(runnable, /\/v1\/ops\/audit\/verify/);
  assert.match(runnable, /\/v1\/ops\/reports\/dossier/);
  assert.doesNotMatch(runnable, /dangerouslySetInnerHTML/);
});
