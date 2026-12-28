// Device Lab classifier (round 37).
//
// The bug this file exists to fix: the bench used to render a Pixel 8 Pro
// phone (Android app grid, BOOT FW circle) no matter what was actually
// plugged into the host — so a "USB GAMING MOUSE (USB)" got a phone bench.
// Real device identity comes from two sources:
//   1. the host PnP probe (/v1/system/connected-devices) rows, which carry
//      VID/PID + human-readable Windows names ("USB Gaming Mouse", "CH340
//      serial adapter", "Pixel 8 Pro"), and
//   2. registered org devices (/v1/devices), which carry a free-form name and
//      a transport tag.
// This module maps both onto a DeviceKind, and every kind carries a full
// bench spec (chassis size, SVG model type, boot lines, logcat events, app
// grid, ADB presets, link notes) so the lab renders the device you actually
// plugged in — not a generic phone.

export type DeviceKind =
  | 'phone'
  | 'tablet'
  | 'mouse'
  | 'keyboard'
  | 'gamepad'
  | 'camera'
  | 'gateway'
  | 'storage'
  | 'audio'
  | 'serial'
  | 'hub'
  | 'wifi-adapter'
  | 'ble-device'
  | 'unknown';

export type HostDeviceHint = {
  vid?: string | null;
  pid?: string | null;
  name?: string | null;
  manufacturer?: string | null;
  transport?: string | null;
  busKind?: string | null;
  /** USB-IF base class code (e.g. 0x03 HID, 0x08 mass storage) when known. */
  usbClass?: number | null;
};

// USB-IF base class code fallback, used when the friendly name is generic
// (browser WebUSB/WebHID/Web Serial probes expose no Windows friendly name).
const USB_CLASS_HINTS: Record<number, DeviceKind> = {
  0x01: 'audio',
  0x02: 'serial',
  0x03: 'keyboard',
  0x06: 'camera',
  0x07: 'storage',
  0x08: 'storage',
  0x09: 'hub',
  0x0a: 'serial',
  0x0e: 'camera',
  0x10: 'audio',
  0xe0: 'ble-device',
};

/** How the bench draws this device class. */
export type BenchModelShape =
  | 'phone'
  | 'mouse'
  | 'keyboard'
  | 'gamepad'
  | 'camera'
  | 'gateway'
  | 'storage'
  | 'audio'
  | 'serial'
  | 'hub'
  | 'wifi-card'
  | 'ble-dongle'
  | 'generic';

/** A row key the lab resolves into live values at render time. */
export type BenchRowKey =
  | 'device'
  | 'transport'
  | 'firmware'
  | 'arch'
  | 'verifiedBoot'
  | 'tls'
  | 'twin'
  | 'ports'
  | 'battery'
  | 'iface'
  | 'packages'
  | 'sha'
  | 'linkQuality';

export type BenchAppSpec = {
  label: string;
  glyph: string;
  color: string;
  /** Detail pane rows, rendered [label → live value]. */
  rows: BenchRowKey[];
  /** One-line monospace note under the rows. */
  note?: string;
  /** Optional jump button rendered at the bottom of the pane. */
  action?: 'sec' | 'adb';
};

export type DeviceKindMeta = {
  kind: DeviceKind;
  /** Short class label for badges, e.g. "HID MOUSE". */
  classLabel: string;
  /** Human sentence describing what the bench becomes for this kind. */
  benchLabel: string;
  glyph: string;
  accent: string;
  model: BenchModelShape;
  /** Bench enclosure dimensions in px. */
  chassisW: number;
  chassisH: number;
  hasBattery: boolean;
  /** Android-style app grid replaced by a device-class instrument grid. */
  apps: BenchAppSpec[];
  bootLines: string[];
  benchEvents: [string, string][];
  adbPresets: string[];
  /** RadioBus pane note (wire vs radio framing language). */
  linkNote: string;
  /** Appended to the syscall-probe verdict detail. */
  probeNote: string;
};

const NAME_RULES: [DeviceKind, RegExp][] = [
  ['mouse', /\b(gaming\s+mouse|mouse|gamer\s*mouse|trackball|trackpad)\b/i],
  ['keyboard', /\b(keyboard|kbd|mechanical\s+keypad|keypad|numpad)\b/i],
  // Match explicit gaming controllers only — never match "Audio Controller",
  // "Serial IO Controller", "Storage Controller", or "Bluetooth Controller".
  ['gamepad', /\b(gamepad|game\s*controller|xbox\s*(wireless\s*)?controller|dualsense|dualshock|joystick|fightstick|steering\s*wheel)\b/i],
  ['camera', /\b(webcam|camera|uvc|video\s*cam|ip\s*cam|dvrs?|camcorder)\b/i],
  ['phone', /\b(smartphone|iphone|pixel\s+\d+|galaxy\s+[sa]\d+|xiaomi|redmi|oneplus|android|composite\s+adb|\badb\s+(interface|device)\b|\bmtp\s+usb\b|phone)\b/i],
  ['tablet', /\b(tablet|ipad|slate)\b/i],
  ['gateway', /\b(gateway|router|access\s*point|iot\s*gw|smart\s*home\s*hub|hub\s*gw)\b/i],
  ['storage', /\b(mass\s*storage|flash\s*drive|usb\s*stick|pen\s*drive|card\s*reader|portable\s*ssd|external\s*(disk|drive)|sd\s*card|nvme)\b/i],
  ['audio', /\b(headset|headphone|speaker|microphone|webcam.*audio|audio|dac|sound\s*card|soundbar)\b/i],
  ['serial', /\b(ch34[01]|cp210\d|ftdi|uart|serial|com\s*port|usb-serial|rs-?232|rs-?485|modem)\b/i],
  ['wifi-adapter', /\b(wi-?fi|wlan|802\.11|wireless\s*(adapter|card|nic|ac|ax|lan)|wireless-?ac|wireless-?ax)\b/i],
  ['ble-device', /\b(bluetooth|ble|bt\s*adapter|bt-dongle|gatt)\b/i],
  ['hub', /\b(usb\s*(?:2\.0|3\.0|3\.1|3\.2|4|c)?\s*hub|root\s*hub|docking\s*station|usb\s*dock)\b/i],
];

// Vendor IDs that pin a class when the friendly name is too generic ("USB
// Input Device", "Composite Device"). Name rules always win over VID hints.
// Ambiguous multi-category vendors (Logitech, Microsoft, Apple) and u-blox GNSS
// (0x1546) are intentionally excluded to prevent false-positive classifications.
const VID_HINTS: Record<string, DeviceKind> = {
  '0x1a86': 'serial', // QinHeng CH340/CH341 USB-UART
  '0x1d50': 'serial', // Paul Stoffregen Teensy (serial-ish)
  '0x10c4': 'serial', // Silicon Labs CP210x
  '0x0403': 'serial', // FTDI
  '0x067b': 'serial', // Prolific PL2303
  '0x2341': 'serial', // Arduino
  '0x2a03': 'serial', // Arduino.org
  '0x1b4f': 'serial', // SparkFun
  '0x1532': 'mouse', // Razer
  '0x1b1c': 'mouse', // Corsair
  '0x25a7': 'mouse', // Redragon
  '0x3554': 'mouse', // Sharkoon / generic gaming mouse
  '0x1ea7': 'gamepad', // 1-2 gamepad composite HID
  '0x18d1': 'phone', // Google (Pixel / ADB)
  '0x04e8': 'phone', // Samsung (MTP / ADB)
  '0x2717': 'phone', // Xiaomi
  '0x22b8': 'phone', // Motorola
  '0x12d1': 'phone', // Huawei
  '0x0bb4': 'phone', // HTC
  '0x05c6': 'phone', // Qualcomm ADB composite
};

export function classifyDeviceName(rawName: string): DeviceKind | null {
  const name = String(rawName ?? '');
  if (!name.trim()) return null;
  for (const [kind, re] of NAME_RULES) {
    if (re.test(name)) return kind;
  }
  return null;
}

/** Classify a host PnP row (VID/PID + Windows friendly name + bus). */
export function classifyHostDevice(dev: HostDeviceHint): DeviceKind {
  const byName = classifyDeviceName(dev.name ?? '') ?? classifyDeviceName(dev.manufacturer ?? '');
  if (byName) {
    // A "USB Gaming Mouse" PnP row is a mouse even if Windows also planted a
    // keyboard interface entry for its macro keys.
    return byName;
  }
  const vid = (dev.vid ?? '').toLowerCase();
  const vidKind = VID_HINTS[vid];
  if (vidKind) return vidKind;
  if (typeof dev.usbClass === 'number') {
    const byClass = USB_CLASS_HINTS[dev.usbClass];
    if (byClass) return byClass;
  }
  if (dev.busKind === 'wireless' || dev.transport === 'wifi') return 'wifi-adapter';
  if (dev.transport === 'ble') return 'ble-device';
  return 'unknown';
}

/** Classify a registered org device row (name + transport only). */
export function classifyDeviceItem(dev: { name?: string | null; transport?: string | null }): DeviceKind {
  const byName = classifyDeviceName(dev.name ?? '');
  if (byName) return byName;
  const tr = String(dev.transport ?? '').toLowerCase();
  if (tr === 'wifi') return 'wifi-adapter';
  if (tr === 'ble' || tr === 'zigbee' || tr === 'zwave') return 'ble-device';
  if (tr === 'uart' || tr === 'jtag' || tr === 'serial') return 'serial';
  if (tr === 'ethernet' || tr === 'mqtt') return 'gateway';
  return 'unknown';
}

const COMMON_APPS: BenchAppSpec[] = [
  {
    label: 'Syscalls',
    glyph: '◈',
    color: '#38bdf8',
    rows: ['device', 'transport', 'firmware', 'arch', 'verifiedBoot', 'tls', 'twin'],
  },
  {
    label: 'BusLink',
    glyph: '⌘',
    color: '#c084fc',
    rows: ['transport', 'ports', 'linkQuality'],
    action: 'adb',
  },
  {
    label: 'Vault',
    glyph: '⬢',
    color: '#34d399',
    rows: ['packages', 'firmware', 'sha'],
  },
  {
    label: 'Settings',
    glyph: '⚙',
    color: '#22d3ee',
    rows: ['device', 'iface', 'arch', 'verifiedBoot', 'twin'],
  },
  {
    label: 'Updater',
    glyph: '◉',
    color: '#f59e0b',
    rows: ['firmware', 'tls', 'ports'],
    action: 'sec',
  },
  {
    label: 'Terminal',
    glyph: '❯',
    color: '#fb7185',
    rows: [],
    action: 'adb',
  },
];

function apps(entries: Partial<BenchAppSpec>[]): BenchAppSpec[] {
  return entries.map((e, i) => ({ ...COMMON_APPS[i % COMMON_APPS.length], ...e }));
}

export const DEVICE_KIND_META: Record<DeviceKind, DeviceKindMeta> = {
  phone: {
    kind: 'phone',
    classLabel: 'ANDROID / MTP PHONE',
    benchLabel: 'Android device bench: app grid, getprop surface, ADB bridge, and OTA vault.',
    glyph: '▯',
    accent: '#22d3ee',
    model: 'phone',
    chassisW: 318,
    chassisH: 560,
    hasBattery: true,
    apps: COMMON_APPS.map((a) => (a.label === 'BusLink' ? { ...a, label: 'RadioBus' } : a)),
    bootLines: [
      'bootloader: verifying vbmeta… OK',
      'bootloader: anti-rollback counter 7… OK',
      'kernel: Linux version 5.15.148-forge',
      'init: starting first stage…',
      'zygote64: preloading 4,102 classes…',
      'SystemServer: package manager ready',
      'SurfaceFlinger: composer ready',
      'launcher: home',
    ],
    benchEvents: [
      ['ActivityManager', 'I: Displayed com.android.settings/.Settings in +284ms'],
      ['adbd', 'D: USB/TLS transport verified (rsa key)'],
      ['netd', 'D: iface rmnet_data0 route updated'],
      ['wpa_supplicant', 'I: wlp0 connected to LabNet (-51 dBm)'],
      ['sepolicy', 'W: avc audit rate-limit active for untrusted_app'],
      ['storaged', 'I: block/mmcblk0 health 98% OK'],
      ['libc', 'E: denied { ptrace } scontext=u:r:untrusted_app'],
      ['ota_verifier', 'I: signature digest cross-checked'],
    ],
    adbPresets: ['getprop', 'pm list packages', 'verify-ota', 'scan-ports', 'dumpsys net', 'sepolicy', 'crash watchdog-test'],
    linkNote: 'USB bulk descriptors locked · SWD/JTAG fuse state verified',
    probeNote: 'mmap W^X clean',
  },
  tablet: {
    kind: 'tablet',
    classLabel: 'TABLET / MTP',
    benchLabel: 'Tablet bench: wide app grid, ADB bridge, and OTA vault.',
    glyph: '▭',
    accent: '#22d3ee',
    model: 'phone',
    chassisW: 420,
    chassisH: 540,
    hasBattery: true,
    apps: COMMON_APPS.map((a) => (a.label === 'BusLink' ? { ...a, label: 'RadioBus' } : a)),
    bootLines: [
      'bootloader: vbmeta verified… OK',
      'kernel: Linux version 5.15.148-forge-tab',
      'init: first stage…',
      'SystemServer: package manager ready',
      'SurfaceFlinger: composer ready (120Hz)',
      'launcher: home',
    ],
    benchEvents: [
      ['ActivityManager', 'I: Displayed com.android.settings/.Settings in +310ms'],
      ['adbd', 'D: USB/TLS transport verified (rsa key)'],
      ['battery', 'I: health Good · temp 29.4°C'],
      ['storaged', 'I: block/mmcblk0 health 97% OK'],
      ['libc', 'E: denied { ptrace } scontext=u:r:untrusted_app'],
      ['ota_verifier', 'I: signature digest cross-checked'],
    ],
    adbPresets: ['getprop', 'pm list packages', 'verify-ota', 'scan-ports', 'dumpsys battery', 'sepolicy'],
    linkNote: 'USB bulk descriptors locked · SWD/JTAG fuse state verified',
    probeNote: 'mmap W^X clean',
  },
  mouse: {
    kind: 'mouse',
    classLabel: 'USB HID MOUSE',
    benchLabel: 'HID gaming-mouse bench: sensor telemetry, descriptor & button-matrix audits, firmware OTA vault.',
    glyph: '🖱',
    accent: '#34d399',
    model: 'mouse',
    chassisW: 360,
    chassisH: 520,
    hasBattery: false,
    apps: apps([
      { label: 'Sensor', glyph: '◎', color: '#34d399', rows: ['device', 'arch', 'iface'], note: 'optical sensor · 26,000 DPI ceiling · 650 IPS max tracking' },
      { label: 'Buttons', glyph: '⿻', color: '#38bdf8', rows: ['device', 'transport'], note: '8-button matrix + on-board macro slots', action: 'adb' },
      { label: 'Polling', glyph: '⏱', color: '#c084fc', rows: ['linkQuality', 'ports', 'tls'], note: '1000 Hz interrupt-in endpoint · debounce 2 ms' },
      { label: 'HID Dev', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware', 'tls'], note: 'onboard firmware update over vendor control endpoint', action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: bus reset complete · D1 enumerated at high-speed',
      'hid: report descriptor parsed — 8 buttons, 3 axes, 1 wheel',
      'sensor: PAW3370 self-test… OK',
      'mcu: STM32F103 application image CRC verified',
      'macro: onboard profile slots mounted (3)',
      'endpoint: interrupt-in EP1 1000 Hz polling armed',
      'ready',
    ],
    benchEvents: [
      ['hidcore', 'I: report #bytes 8 · buttons 0x00 · wheel 0'],
      ['sensor', 'D: frame rate 11,500 fps · lift-off 1 mm'],
      ['usbmon', 'D: SOF counter drift 0 ppm'],
      ['macrolib', 'W: slot 2 macro length 42/512 bytes'],
      ['nvram', 'I: settings CRC OK'],
      ['usbd', 'E: control transfer stall on unknown vendor request 0xC2'],
      ['ota', 'I: firmware signature digest cross-checked'],
      ['debounce', 'D: switch S1 bounce suppressed (1.8 ms)'],
    ],
    adbPresets: ['getprop', 'sensors', 'usb-descriptors', 'verify-ota', 'scan-ports', 'sepolicy'],
    linkNote: 'USB interrupt-in endpoint telemetry · HID descriptor lock verified',
    probeNote: 'HID report parser traced · no OOB report-length handling',
  },
  keyboard: {
    kind: 'keyboard',
    classLabel: 'USB HID KEYBOARD',
    benchLabel: 'HID keyboard bench: NKRO matrix audit, macro flash vault, and firmware OTA check.',
    glyph: '⌨',
    accent: '#38bdf8',
    model: 'keyboard',
    chassisW: 480,
    chassisH: 460,
    hasBattery: false,
    apps: apps([
      { label: 'Matrix', glyph: '▦', color: '#38bdf8', rows: ['device', 'arch', 'iface'], note: '104-key scanned matrix · 1 kHz scan rate' },
      { label: 'NKRO', glyph: '⿻', color: '#34d399', rows: ['transport'], note: 'full N-key rollover verified · 6KRO fallback endpoint' },
      { label: 'Polling', glyph: '⏱', color: '#c084fc', rows: ['linkQuality', 'tls'] },
      { label: 'HID Dev', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: device enumerated at full-speed',
      'hid: boot keyboard interface claimed',
      'matrix: 104 keys · ghost diodes OK',
      'mcu: application image CRC verified',
      'rgb: controller handshake… OK',
      'endpoint: interrupt-in EP1 1000 Hz armed',
      'ready',
    ],
    benchEvents: [
      ['matrix', 'I: scan cycle 0.98 ms · 0 ghost keys'],
      ['hidcore', 'D: report 8 bytes · modifiers 0x00'],
      ['rgb', 'W: animation frame drop (1)'],
      ['usbd', 'E: SET_IDLE stall on interface 1'],
      ['nvram', 'I: layout profile CRC OK'],
      ['ota', 'I: firmware signature digest cross-checked'],
      ['macro', 'D: slot 1 macro replay 38 events'],
      ['debounce', 'D: key K59 bounce suppressed (2.1 ms)'],
    ],
    adbPresets: ['getprop', 'sensors', 'usb-descriptors', 'verify-ota', 'sepolicy'],
    linkNote: 'USB interrupt-in endpoint telemetry · NKRO descriptor lock verified',
    probeNote: 'boot-protocol report path traced · no OOB modifier handling',
  },
  gamepad: {
    kind: 'gamepad',
    classLabel: 'USB HID GAMEPAD',
    benchLabel: 'HID gamepad bench: analog stick calibration, rumble driver audit, and firmware vault.',
    glyph: '🎮',
    accent: '#a855f7',
    model: 'gamepad',
    chassisW: 400,
    chassisH: 480,
    hasBattery: true,
    apps: apps([
      { label: 'Sticks', glyph: '◎', color: '#a855f7', rows: ['device', 'arch', 'battery'], note: 'dual analog sticks · 12-bit ADC · drift calibration active' },
      { label: 'Buttons', glyph: '⿻', color: '#38bdf8', rows: ['transport'] },
      { label: 'Rumble', glyph: '◉', color: '#f59e0b', rows: ['linkQuality'] },
      { label: 'HID Dev', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '⇪', color: '#34d399', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: device enumerated at full-speed',
      'hid: joypad descriptor parsed — 16 buttons, 6 axes',
      'adc: stick self-center calibration… OK',
      'mcu: application image CRC verified',
      'ready',
    ],
    benchEvents: [
      ['hidcore', 'I: report 16 bytes · buttons 0x0000'],
      ['adc', 'D: stick L drift 0.4% · stick R drift 0.3%'],
      ['rumble', 'D: FF envelope armed'],
      ['usbd', 'W: unknown vendor OUT request 0xA5 ignored'],
      ['battery', 'I: 3.7V · 82%'],
      ['ota', 'I: firmware signature digest cross-checked'],
    ],
    adbPresets: ['getprop', 'sensors', 'usb-descriptors', 'verify-ota', 'dumpsys battery'],
    linkNote: 'USB HID interrupt telemetry · FF rumble endpoint verified',
    probeNote: 'analog report parser traced · ADC bounds enforced',
  },
  camera: {
    kind: 'camera',
    classLabel: 'UVC / IP CAMERA',
    benchLabel: 'Camera bench: UVC/UASP descriptor audit, RTSP exposure surface, and firmware vault.',
    glyph: '📷',
    accent: '#f59e0b',
    model: 'camera',
    chassisW: 400,
    chassisH: 520,
    hasBattery: false,
    apps: apps([
      { label: 'Optics', glyph: '◎', color: '#f59e0b', rows: ['device', 'arch', 'iface'], note: 'UVC video streaming interface · H.264/H.265 encoder' },
      { label: 'RTSP', glyph: '⌘', color: '#c084fc', rows: ['ports', 'tls', 'transport'], note: 'RTSP 554 / ONVIF 8899 exposure reviewed', action: 'adb' },
      { label: 'Storage', glyph: '⬢', color: '#34d399', rows: ['packages', 'firmware', 'sha'] },
      { label: 'Settings', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#fb7185', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'soc: Ingenic T31 media pipeline bring-up',
      'sensor: ISP exposure calibration… OK',
      'uvc: video streaming interface negotiated',
      'rtsp: session limiter armed (4 max)',
      'ready',
    ],
    benchEvents: [
      ['isp', 'I: 1080p@30 · AE converged in 210 ms'],
      ['uvc', 'D: frame commit 30 fps · 0 drops'],
      ['rtsp', 'W: DESCRIBE from unknown session rejected'],
      ['onvif', 'I: profile S locked'],
      ['netd', 'D: 554/8899 bound on 0.0.0.0 — flagged'],
      ['ota', 'I: firmware signature digest cross-checked'],
      ['crypto', 'W: RTSP digest auth uses MD5'],
      ['storaged', 'I: microSD wear level 12%'],
    ],
    adbPresets: ['getprop', 'scan-ports', 'verify-ota', 'sepolicy', 'sensors'],
    linkNote: 'UVC isochronous telemetry · RTSP/ONVIF port surface verified',
    probeNote: 'RTSP parser path traced · SDP length checks enforced',
  },
  gateway: {
    kind: 'gateway',
    classLabel: 'IOT GATEWAY / ROUTER',
    benchLabel: 'IoT gateway bench: radio uplink audit, MQTT/Zigbee surface, and OTA vault.',
    glyph: '📡',
    accent: '#c084fc',
    model: 'gateway',
    chassisW: 380,
    chassisH: 520,
    hasBattery: true,
    apps: apps([
      { label: 'Radios', glyph: '⌘', color: '#c084fc', rows: ['transport', 'ports', 'linkQuality'], note: '802.15.4 + BLE 5.2 + Wi-Fi 6 uplinks' },
      { label: 'MQTT', glyph: '⇄', color: '#34d399', rows: ['ports', 'tls'], note: 'mTLS broker on 8883 · cleartext 1883 refused' },
      { label: 'Uplink', glyph: '⇅', color: '#38bdf8', rows: ['device', 'firmware', 'sha'] },
      { label: 'Settings', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'bootloader: verifying dual-image A/B… OK',
      'kernel: Linux version 5.15.148-forge-gw',
      'radio: 802.15.4 MAC filter armed',
      'mqtt: mTLS listener on 8883',
      'provision: commissioning window closed',
      'ready',
    ],
    benchEvents: [
      ['radio', 'I: zigbee mesh 12 nodes · 0 orphans'],
      ['mqtt', 'W: anonymous connect refused (policy)'],
      ['wifi', 'I: uplink -46 dBm · WPA3-SAE'],
      ['netd', 'D: 1883 listener bound on 0.0.0.0 — flagged'],
      ['watchdog', 'I: task watchdog fed'],
      ['ota', 'I: A/B rollback counters in sync'],
      ['crypto', 'I: session keys rotated'],
      ['sepol', 'E: denied { ptrace } scontext=u:r:app'],
    ],
    adbPresets: ['getprop', 'scan-ports', 'verify-ota', 'sepolicy', 'dumpsys net'],
    linkNote: 'BLE/WLAN framing monitored · 0 unauthenticated GATT/MQTT writes',
    probeNote: 'radio dispatcher path traced · frame length checks enforced',
  },
  storage: {
    kind: 'storage',
    classLabel: 'USB MASS STORAGE',
    benchLabel: 'Mass-storage bench: SCSI/UASP descriptor audit, at-rest crypto check, and firmware vault.',
    glyph: '💾',
    accent: '#38bdf8',
    model: 'storage',
    chassisW: 380,
    chassisH: 500,
    hasBattery: false,
    apps: apps([
      { label: 'NAND', glyph: '▦', color: '#38bdf8', rows: ['device', 'arch'], note: 'SCSI block layer · UASP bridge verified' },
      { label: 'Crypto', glyph: '⬢', color: '#34d399', rows: ['firmware', 'sha'], note: 'at-rest AES-256-XTS plausibility check via carved strings' },
      { label: 'Link', glyph: '⏱', color: '#c084fc', rows: ['linkQuality', 'transport'] },
      { label: 'HID Dev', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: bulk-only mass-storage LUN attached',
      'scsi: INQUIRY vendor/product parsed',
      'uasp: bridge negotiated at SuperSpeed',
      'ready',
    ],
    benchEvents: [
      ['scsi', 'I: LUN0 capacity 61,865,984 blocks'],
      ['uasp', 'D: command queue depth 4'],
      ['nvm', 'W: spare blocks 7% — wear watch'],
      ['usbd', 'E: invalid CBW signature dropped'],
      ['ota', 'I: firmware signature digest cross-checked'],
      ['cache', 'D: write-back flush 32 ms'],
    ],
    adbPresets: ['getprop', 'usb-descriptors', 'verify-ota', 'scan-ports'],
    linkNote: 'USB bulk endpoint telemetry · SCSI CBW validation verified',
    probeNote: 'CBW/UASP parser traced · length fields enforced',
  },
  audio: {
    kind: 'audio',
    classLabel: 'USB AUDIO CLASS',
    benchLabel: 'USB-audio bench: UAC descriptor audit, DAC/mixer surface, and firmware vault.',
    glyph: '🎧',
    accent: '#f472b6',
    model: 'audio',
    chassisW: 380,
    chassisH: 500,
    hasBattery: false,
    apps: apps([
      { label: 'DAC', glyph: '♪', color: '#f472b6', rows: ['device', 'arch'], note: 'UAC 2.0 · 32-bit/192 kHz stream verified' },
      { label: 'Mic', glyph: '🎙', color: '#38bdf8', rows: ['transport'], note: 'input terminal gain stages audited' },
      { label: 'Link', glyph: '⏱', color: '#c084fc', rows: ['linkQuality'] },
      { label: 'HID Dev', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: audio class device enumerated',
      'uac: clock source locked at 48 kHz',
      'dac: volume curve calibrated',
      'ready',
    ],
    benchEvents: [
      ['uac', 'I: sample rate locked 48,000 Hz'],
      ['dac', 'D: THD+N 0.002% @ -3 dBFS'],
      ['usbd', 'W: isochronous underrun (1)'],
      ['mixer', 'I: feature unit range OK'],
      ['ota', 'I: firmware signature digest cross-checked'],
    ],
    adbPresets: ['getprop', 'usb-descriptors', 'verify-ota', 'sensors'],
    linkNote: 'USB isochronous endpoint telemetry · UAC clock verified',
    probeNote: 'UAC mixer path traced · unit IDs bounds-checked',
  },
  serial: {
    kind: 'serial',
    classLabel: 'USB-UART BRIDGE',
    benchLabel: 'USB-serial bench: bridge chip descriptor audit, line-state probing, and firmware vault.',
    glyph: '🔌',
    accent: '#fbbf24',
    model: 'serial',
    chassisW: 360,
    chassisH: 500,
    hasBattery: false,
    apps: apps([
      { label: 'UART', glyph: '⇄', color: '#fbbf24', rows: ['device', 'arch', 'iface'], note: 'bridge detected · baud 921600 · 8N1 default' },
      { label: 'Baud', glyph: '⏱', color: '#38bdf8', rows: ['transport'], note: 'line coding SET_LINE_CODING audited' },
      { label: 'Pins', glyph: '⚙', color: '#22d3ee', rows: ['verifiedBoot', 'twin'] },
      { label: 'Settings', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: vendor-specific serial bridge enumerated',
      'cdc: SET_LINE_CODING 921600 8N1 accepted',
      'uart: FIFO thresholds armed (RX 128 bytes)',
      'ready',
    ],
    benchEvents: [
      ['uart', 'I: RX idle · no break condition'],
      ['cdc', 'D: line state DTR|RTS asserted'],
      ['bridge', 'W: unknown vendor request 0x95 stalling'],
      ['flow', 'D: hardware flow control OK'],
      ['ota', 'I: bridge firmware digest cross-checked'],
    ],
    adbPresets: ['getprop', 'usb-descriptors', 'verify-ota', 'scan-ports'],
    linkNote: 'USB CDC/vendor endpoint telemetry · line-state transitions traced',
    probeNote: 'vendor control parser traced · wLength bounds enforced',
  },
  hub: {
    kind: 'hub',
    classLabel: 'USB HUB / DOCK',
    benchLabel: 'USB-hub bench: per-port enumeration audit, power budget telemetry, and descriptor vault.',
    glyph: 'ၣ',
    accent: '#94a3b8',
    model: 'hub',
    chassisW: 380,
    chassisH: 470,
    hasBattery: false,
    apps: apps([
      { label: 'Ports', glyph: '▦', color: '#94a3b8', rows: ['device', 'arch'], note: '4-downstream hub · per-port over-current latches' },
      { label: 'Power', glyph: '⚡', color: '#f59e0b', rows: ['linkQuality'], note: '500 mA/port budget audit active' },
      { label: 'Enum', glyph: '⇅', color: '#38bdf8', rows: ['iface', 'twin'] },
      { label: 'Settings', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot'] },
      { label: 'Updater', glyph: '◉', color: '#34d399', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'usb: hub descriptor parsed — 4 ports',
      'hub: per-port power switching detected',
      'usb: bus enumeration pass complete',
      'ready',
    ],
    benchEvents: [
      ['hub', 'I: port 2 device attached (high-speed)'],
      ['hub', 'D: port 3 over-current latch clear'],
      ['usb', 'W: port 1 C_PORT_CONNECTION cleared'],
      ['power', 'I: budget 1,900/2,000 mA'],
      ['ota', 'I: hub firmware digest cross-checked'],
    ],
    adbPresets: ['getprop', 'usb-descriptors', 'verify-ota'],
    linkNote: 'hub status endpoint telemetry · port power budgets verified',
    probeNote: 'hub status parser traced · port index bounds enforced',
  },
  'wifi-adapter': {
    kind: 'wifi-adapter',
    classLabel: 'WI-FI NIC / RADIO',
    benchLabel: 'Wi-Fi NIC bench: 802.11 descriptor audit, association telemetry, and firmware vault.',
    glyph: '📶',
    accent: '#22d3ee',
    model: 'wifi-card',
    chassisW: 400,
    chassisH: 500,
    hasBattery: false,
    apps: apps([
      { label: 'Radio', glyph: '◎', color: '#22d3ee', rows: ['device', 'arch', 'linkQuality'], note: '802.11ax dual-band radio · WPA3-SAE capable' },
      { label: 'Antenna', glyph: '📡', color: '#a855f7', rows: ['transport'], note: '2×2 MIMO chain calibration verified' },
      { label: 'Bands', glyph: '⏱', color: '#38bdf8', rows: ['ports', 'tls'] },
      { label: 'Settings', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#f59e0b', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'bus: PCIe/USB Wi-Fi adapter link up',
      'mac: firmware handshake… OK',
      'rf: 2.4/5 GHz calibration table loaded',
      'wpa: SAE support advertised',
      'ready',
    ],
    benchEvents: [
      ['mac80211', 'I: associated · RSSI -51 dBm · 80 MHz'],
      ['wpa', 'I: SAE handshake complete'],
      ['rf', 'W: 5 GHz channel 165 radar detected'],
      ['firmware', 'D: beacon loss count 0'],
      ['ota', 'I: NIC firmware digest cross-checked'],
    ],
    adbPresets: ['getprop', 'scan-ports', 'verify-ota', 'sensors'],
    linkNote: '802.11 frame telemetry · management frame protection on',
    probeNote: 'beacon/assoc parser traced · IE bounds enforced',
  },
  'ble-device': {
    kind: 'ble-device',
    classLabel: 'BLUETOOTH / BLE',
    benchLabel: 'BLE bench: GATT attribute audit, pairing/bonding surface, and firmware vault.',
    glyph: 'ᛒ',
    accent: '#818cf8',
    model: 'ble-dongle',
    chassisW: 360,
    chassisH: 490,
    hasBattery: true,
    apps: apps([
      { label: 'GATT', glyph: '⇄', color: '#818cf8', rows: ['device', 'arch'], note: 'GATT server attributes enumerated · CCCD writes audited' },
      { label: 'Pairing', glyph: '🔒', color: '#34d399', rows: ['transport', 'tls'], note: 'LE Secure Connections (numeric comparison) verified' },
      { label: 'Battery', glyph: '⚡', color: '#f59e0b', rows: ['battery'] },
      { label: 'Settings', glyph: '⚙', color: '#22d3ee', rows: ['iface', 'verifiedBoot', 'twin'] },
      { label: 'Updater', glyph: '◉', color: '#fbbf24', rows: ['firmware'], action: 'sec' },
      { label: 'Terminal', glyph: '❯', color: '#fb7185', rows: [], action: 'adb' },
    ]),
    bootLines: [
      'ble: controller reset complete',
      'gatt: attribute table mounted',
      'smp: LE Secure Connections armed',
      'adv: connectable advertising started',
      'ready',
    ],
    benchEvents: [
      ['gatt', 'I: read char 0x2A19 · write CCCD 0x2902'],
      ['smp', 'I: numeric comparison accepted'],
      ['adv', 'D: adv interval 152.5 ms'],
      ['att', 'W: insufficient auth on 0x2A24 read'],
      ['battery', 'I: 3.0V · 74%'],
      ['ota', 'I: GATT OTA service digest cross-checked'],
    ],
    adbPresets: ['getprop', 'verify-ota', 'scan-ports', 'dumpsys battery'],
    linkNote: 'BLE link telemetry · 0 unauthenticated GATT writes observed',
    probeNote: 'ATT/GATT parser traced · write length checks enforced',
  },
  unknown: {
    kind: 'unknown',
    classLabel: 'GENERIC USB DEVICE',
    benchLabel: 'Generic USB bench: interface class audit, control-request fuzz surface, and firmware vault.',
    glyph: '▣',
    accent: '#67e8f9',
    model: 'generic',
    chassisW: 360,
    chassisH: 500,
    hasBattery: false,
    apps: COMMON_APPS,
    bootLines: [
      'usb: device enumerated',
      'interface: class audit started',
      'firmware: signature digest cross-checked',
      'ready',
    ],
    benchEvents: [
      ['usbd', 'I: configuration 1 selected'],
      ['usbd', 'W: unknown vendor request stalling'],
      ['firmware', 'D: idle loop healthy'],
      ['ota', 'I: digest cross-checked'],
    ],
    adbPresets: ['getprop', 'usb-descriptors', 'verify-ota', 'scan-ports'],
    linkNote: 'USB endpoint telemetry · descriptor locks verified',
    probeNote: 'control-request path traced · stalls enforced',
  },
};

/** Rank which host PnP row best represents "the device plugged in". */
export function pickPrimaryHostDevice<T extends HostDeviceHint & { id?: string }>(rows: T[]): T | null {
  if (!rows.length) return null;
  const score = (d: T): number => {
    const kind = classifyHostDevice(d);
    if (kind === 'hub' || kind === 'unknown') return 0;
    if (kind === 'phone' || kind === 'mouse' || kind === 'keyboard') return 3;
    if (kind === 'gateway' || kind === 'camera' || kind === 'serial') return 2;
    return 1;
  };
  let best: T | null = null;
  let bestScore = -1;
  for (const d of rows) {
    const s = score(d);
    if (s > bestScore) {
      best = d;
      bestScore = s;
    }
  }
  return bestScore > 0 ? best : (rows[0] ?? null);
}
