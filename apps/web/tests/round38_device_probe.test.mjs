import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { classifyHostDevice, DEVICE_KIND_META } from '../app/lab/deviceClassifier.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, '../app');
const read = (rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

test('USB base class codes map browser-probed devices onto the right bench class', () => {
  // Generic names from WebUSB/WebHID carry no Windows friendly name, so the
  // USB-IF class code must pick the bench class instead of falling back to phone.
  assert.equal(classifyHostDevice({ name: 'USB Device (class 0x08)', usbClass: 0x08 }), 'storage');
  assert.equal(classifyHostDevice({ name: 'USB Device', usbClass: 0x0e }), 'camera');
  assert.equal(classifyHostDevice({ name: 'USB Device', usbClass: 0x01 }), 'audio');
  assert.equal(classifyHostDevice({ name: 'USB Device', usbClass: 0x09 }), 'hub');
  assert.equal(classifyHostDevice({ name: 'USB Device', usbClass: 0x02 }), 'serial');
  assert.equal(classifyHostDevice({ name: 'USB Device', usbClass: 0xe0 }), 'ble-device');
  assert.equal(classifyHostDevice({ name: 'USB Device', usbClass: 0x03 }), 'keyboard');

  // Friendly names still win over the coarse class code (mouse vs keyboard HID).
  assert.equal(classifyHostDevice({ name: 'USB GAMING MOUSE (USB)', usbClass: 0x03 }), 'mouse');
  // All 14 bench classes remain intact.
  assert.equal(Object.keys(DEVICE_KIND_META).length, 14);
});

test('Device Lab browser hardware probe and 3D-style bench model are wired', () => {
  const probe = read('lab/deviceProbe.ts');
  assert.match(probe, /navigator/);
  assert.match(probe, /nav\.usb\?\.getDevices/);
  assert.match(probe, /nav\.hid\?\.getDevices/);
  assert.match(probe, /nav\.serial\?\.getPorts/);
  assert.match(probe, /nav\.bluetooth\?\.getDevices/);
  assert.match(probe, /requestDevice/);
  assert.match(probe, /classifyUsbClass/);
  assert.match(probe, /mergeProbedDevices/);
  assert.match(probe, /source: ProbeSource/);
  assert.doesNotMatch(probe, /dangerouslySetInnerHTML/);

  const lab = read('lab/AndroidLab.tsx');
  assert.match(lab, /enumerateBrowserDevices/);
  assert.match(lab, /requestBrowserDevices/);
  assert.match(lab, /mergeProbedDevices/);
  assert.match(lab, /probeSourceLabel/);
  assert.match(lab, /Pair Browser HW/);
  assert.match(lab, /identity=\{hostIdentity\}/);

  const model = read('lab/DeviceBenchModel.tsx');
  assert.match(model, /<svg/);
  assert.doesNotMatch(model, /dangerouslySetInnerHTML/);
  assert.match(model, /data-extruded="true"/);
  assert.match(model, /data-model-shape=\{meta\.model\}/);
  assert.match(model, /feOffset/);
  assert.match(model, /sf-bm-floor-/);
  assert.match(model, /identityLine/);
  assert.match(model, /isometric|Isometric/i);
});
