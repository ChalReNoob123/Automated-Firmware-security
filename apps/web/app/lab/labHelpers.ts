import type { DeviceKind } from './deviceClassifier';

export type LabProfile = {
  id: string;
  name: string;
  arch: 'arm' | 'aarch64' | 'mipsel';
  soc: string;
  android: string;
  ram: string;
  memoryMb: number;
  defaultPorts: string;
  /** Device class this bench profile models (round 37 device-kind benches). */
  kind?: DeviceKind;
  /** Default bench package/service registry for app-framework devices. */
  defaultPackages?: string[];
};

export const PROFILES: LabProfile[] = [
  {
    id: 'pixel',
    name: 'Pixel 8 Pro',
    arch: 'aarch64',
    soc: 'Tensor G3',
    android: '14 (API 34)',
    ram: '12 GB',
    memoryMb: 1024,
    defaultPorts: '443, 8883',
    kind: 'phone',
    defaultPackages: ['com.android.settings', 'com.android.browser', 'com.android.files', 'com.vendor.ota'],
  },
  {
    id: 'gateway',
    name: 'IoT Gateway GW-200',
    arch: 'arm',
    soc: 'Cortex-A53',
    android: '13 Go (API 33)',
    ram: '2 GB',
    memoryMb: 512,
    defaultPorts: '443, 8883, 1883',
    kind: 'gateway',
    defaultPackages: ['com.vendor.gw.mqtt', 'com.vendor.gw.zigbee', 'com.vendor.ota'],
  },
  {
    id: 'cam',
    name: 'Smart Cam C1',
    arch: 'mipsel',
    soc: 'Ingenic T31',
    android: '11 (API 30)',
    ram: '512 MB',
    memoryMb: 256,
    defaultPorts: '80, 554, 5555',
    kind: 'camera',
    defaultPackages: ['com.vendor.cam.rtsp', 'com.vendor.cam.onvif', 'com.vendor.ota'],
  },
  // ---- Device-class bench profiles (round 37): the lab now renders the
  // class of device actually plugged into the host instead of dressing
  // everything up as a phone. These carry honest SoC/ISA specs for their
  // hardware class and no app-framework package registry.
  {
    id: 'mouse-hid',
    name: 'USB HID Gaming Mouse',
    arch: 'arm',
    soc: 'STM32F103 (Cortex-M3)',
    android: 'HID firmware 2.1',
    ram: '64 KB SRAM',
    memoryMb: 128,
    defaultPorts: '',
    kind: 'mouse',
  },
  {
    id: 'keyboard-hid',
    name: 'USB HID Keyboard',
    arch: 'arm',
    soc: 'STM32L432 (Cortex-M4)',
    android: 'HID firmware 1.7',
    ram: '64 KB SRAM',
    memoryMb: 128,
    defaultPorts: '',
    kind: 'keyboard',
  },
  {
    id: 'gamepad-hid',
    name: 'USB HID Gamepad',
    arch: 'arm',
    soc: 'nRF52840 (Cortex-M4F)',
    android: 'HID firmware 3.0',
    ram: '256 KB SRAM',
    memoryMb: 256,
    defaultPorts: '',
    kind: 'gamepad',
  },
  {
    id: 'storage-msc',
    name: 'USB Mass Storage Bridge',
    arch: 'arm',
    soc: 'NAND controller MCU',
    android: 'MSC firmware 1.2',
    ram: '128 KB SRAM',
    memoryMb: 128,
    defaultPorts: '',
    kind: 'storage',
  },
  {
    id: 'serial-bridge',
    name: 'USB-UART Serial Bridge',
    arch: 'arm',
    soc: 'CH340-class bridge MCU',
    android: 'CDC firmware 3.4',
    ram: '32 KB SRAM',
    memoryMb: 64,
    defaultPorts: '',
    kind: 'serial',
  },
  {
    id: 'wifi-nic',
    name: 'Wi-Fi 6 NIC',
    arch: 'arm',
    soc: '802.11ax baseband MAC',
    android: 'NIC firmware 17.5',
    ram: '512 KB SRAM',
    memoryMb: 256,
    defaultPorts: '',
    kind: 'wifi-adapter',
  },
  {
    id: 'ble-periph',
    name: 'BLE 5.2 Peripheral',
    arch: 'arm',
    soc: 'nRF52832 (Cortex-M4F)',
    android: 'SoftDevice S140 7.3',
    ram: '128 KB SRAM',
    memoryMb: 128,
    defaultPorts: '',
    kind: 'ble-device',
  },
  {
    id: 'audio-uac',
    name: 'USB Audio DAC',
    arch: 'arm',
    soc: 'XMOS XU208',
    android: 'UAC 2.0 firmware 4.1',
    ram: '512 KB SRAM',
    memoryMb: 256,
    defaultPorts: '',
    kind: 'audio',
  },
  {
    id: 'hub-usb3',
    name: 'USB 3.0 Hub',
    arch: 'arm',
    soc: 'VL813 hub controller',
    android: 'Hub firmware 1.0',
    ram: '16 KB SRAM',
    memoryMb: 64,
    defaultPorts: '',
    kind: 'hub',
  },
  {
    id: 'tablet-mtp',
    name: 'Android Tablet',
    arch: 'aarch64',
    soc: 'Snapdragon 8 Gen 2',
    android: '14 (API 34)',
    ram: '8 GB',
    memoryMb: 1024,
    defaultPorts: '443, 8883',
    kind: 'tablet',
    defaultPackages: ['com.android.settings', 'com.android.browser', 'com.vendor.ota'],
  },
  {
    id: 'generic-usb',
    name: 'Generic USB Device',
    arch: 'arm',
    soc: 'Unidentified MCU',
    android: 'vendor firmware',
    ram: 'unknown',
    memoryMb: 128,
    defaultPorts: '',
    kind: 'unknown',
  },
];

/** The three classic app-framework presets shown as quick picks in the UI. */
export const CLASSIC_PROFILES: LabProfile[] = PROFILES.slice(0, 3);

/** Map a detected device class onto the bench profile that models it. */
export function profileForKind(kind: DeviceKind): LabProfile {
  return (
    PROFILES.find((p) => p.kind === kind) ??
    PROFILES.find((p) => p.kind === (kind === 'phone' ? 'phone' : 'unknown')) ??
    PROFILES[0]
  );
}

export type DeviceItem = { id: string; name: string; transport: string; attested?: boolean };
export type FirmwareItem = {
  id: string;
  version: string;
  sha256: string;
  bytes: number;
  deviceId?: string | null;
  encryptedAtRest?: boolean;
  createdAt?: string;
};

export type TwinSession = {
  id: string;
  arch: string;
  memoryMb: number;
  backend: string;
  status: string;
  bootDeadline?: string;
  launchError?: string;
  image?: {
    firmwareId: string;
    version: string;
    sha256: string;
    bytes: number;
    elf: { machine: string; bits: number; endian: string; entry: string; exeType: string } | null;
    banner: string[];
  };
  bootLog: string[];
  inputTrace: string[];
  snapshots: { id: string; stateHash: string; inputTrace: string[]; createdAt: string; note?: string }[];
  crashes: { id: string; reason: string; snapshotId: string | null; inputTrace: string[]; at: string }[];
};

export type EndpointAuditReport = {
  deviceId: string;
  transport: string;
  auditedAt: string;
  overallPosture: 'hardened' | 'needs-remediation' | 'critical-exposure';
  trafficRiskScore: number;
  protocolFindingsCount: number;
  checks: { vector: string; status: 'pass' | 'fail' | 'warn'; severity: string; detail: string; remediation: string }[];
};

export type PipelineRunDoc = {
  runId: string;
  status: 'queued' | 'running' | 'done' | 'failed';
  findingsCount?: number;
  error?: string;
  metrics?: Record<string, unknown>;
  stageStatus?: Record<string, string>;
};

export type LabSnap = {
  id: string;
  at: string;
  hash: string;
  state: string;
  twinSnapshotId?: string;
  note?: string;
};

export function djb2Hex(s: string): string {
  let h = 5381;
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0;
  return h.toString(16).padStart(8, '0');
}

export function humanBytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / 1024 / 1024).toFixed(2)} MB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${n} B`;
}

export function parsePortsList(raw: string): number[] {
  return raw
    .split(/[\s,]+/)
    .map((s) => parseInt(s.trim(), 10))
    .filter((n) => Number.isFinite(n) && n >= 1 && n <= 65535);
}

export type AdbContext = {
  profile: LabProfile;
  packages: string[];
  device?: DeviceItem | null;
  firmware?: FirmwareItem | null;
  twin?: TwinSession | null;
  secureBoot: boolean;
  tlsVersion: string;
  portsRaw: string;
  /** Device class of the live target (round 37). */
  kind?: DeviceKind;
  /** Host PnP identity for the attached device, when bridged from the host probe. */
  host?: { vid: string | null; pid: string | null; manufacturer: string | null; serial: string | null } | null;
};

export type AdbExecResult = {
  lines: string[];
  nextPackages?: string[];
  action?: 'reboot' | 'crash';
  crashReason?: string;
};

function profileNameOf(ctx: AdbContext): string {
  return ctx.device?.name ?? ctx.profile.name;
}

function ifaceClassOf(kind: DeviceKind): string {
  switch (kind) {
    case 'mouse':
      return 'HID boot mouse';
    case 'keyboard':
      return 'HID boot keyboard';
    case 'gamepad':
      return 'HID joypad';
    case 'camera':
      return 'UVC video streaming';
    case 'audio':
      return 'USB Audio Class 2.0';
    case 'storage':
      return 'Mass Storage bulk-only';
    case 'serial':
      return 'CDC / vendor serial';
    case 'wifi-adapter':
      return '802.11 wireless MAC';
    case 'ble-device':
      return 'Bluetooth HCI';
    case 'hub':
      return 'Hub class';
    default:
      return 'vendor-specific';
  }
}

function ifaceClassCodeOf(kind: DeviceKind): string {
  switch (kind) {
    case 'mouse':
    case 'keyboard':
    case 'gamepad':
      return '0x03 (HID)';
    case 'camera':
      return '0x0E (Video)';
    case 'audio':
      return '0x01 (Audio)';
    case 'storage':
      return '0x08 (Mass Storage)';
    case 'serial':
      return '0x0A (CDC-Data)';
    case 'wifi-adapter':
    case 'ble-device':
      return '0xE0 (Wireless)';
    case 'hub':
      return '0x09 (Hub)';
    default:
      return '0xFF (vendor)';
  }
}

function hidReportOf(kind: DeviceKind): string {
  switch (kind) {
    case 'mouse':
      return '8 buttons · 3 axes (X/Y/wheel) · report length 8 bytes';
    case 'keyboard':
      return '104 keys · 6KRO boot protocol + NKRO vendor reports';
    case 'gamepad':
      return '16 buttons · 6 axes (2× stick, 2× trigger) · rumble FF endpoint';
    default:
      return 'none (non-HID interface class)';
  }
}

export function runLocalAdbCommand(raw: string, ctx: AdbContext): AdbExecResult {
  const trimmed = raw.trim();
  const [cmd, ...rest] = trimmed.split(/\s+/);
  const arg = rest.join(' ');
  const lines: string[] = [`shell@${ctx.profile.id} $ ${trimmed}`];
  const ports = parsePortsList(ctx.portsRaw);
  const kind: DeviceKind = ctx.kind ?? ctx.profile.kind ?? 'unknown';
  const isAppFramework = kind === 'phone' || kind === 'tablet' || kind === 'gateway' || kind === 'camera';
  const hasBattery = kind === 'phone' || kind === 'tablet' || kind === 'gateway' || kind === 'gamepad' || kind === 'ble-device';
  const host = ctx.host ?? null;

  switch (cmd) {
    case 'help':
      lines.push(
        'getprop | uname -a | pm list packages | dumpsys <battery|ota|net> | ls /system | cat /proc/cpuinfo',
        'verify-ota | scan-ports | sepolicy | usb-descriptors | sensors | install <pkg> | uninstall <pkg> | crash <reason> | reboot | whoami'
      );
      return { lines };
    case 'whoami':
    case 'id':
      lines.push('uid=2000(shell) gid=2000(shell) groups=2000(shell),1007(log),adb');
      return { lines };
    case 'uname':
      lines.push(`Linux ${ctx.profile.id} 5.15.148-sentinelforge #1 SMP PREEMPT ${ctx.profile.arch}`);
      return { lines };
    case 'getprop':
      lines.push(
        `[ro.product.model]: [${ctx.profile.name}]`,
        `[ro.product.cpu.abi]: [${ctx.profile.arch}]`,
        `[ro.build.version.release]: [${ctx.profile.android}]`,
        `[ro.hardware]: [${ctx.profile.soc}]`,
        `[ro.boot.verifiedbootstate]: [${ctx.secureBoot ? 'green' : 'orange'}]`,
        `[ro.sf.tls.min]: [${ctx.tlsVersion || 'unspecified'}]`,
        `[ro.sf.device.id]: [${ctx.device?.id ?? 'unlinked'}]`,
        `[ro.sf.firmware.sha256]: [${ctx.firmware?.sha256 ? ctx.firmware.sha256.slice(0, 16) + '…' : 'none'}]`
      );
      return { lines };
    case 'pm':
      if (rest[0] === 'list' && rest[1] === 'packages') {
        if (ctx.packages.length === 0 && !isAppFramework) {
          lines.push('no app-framework package registry on this device class (bare-metal firmware target)');
        }
        ctx.packages.forEach((p) => lines.push(`package:${p}`));
      } else {
        lines.push('usage: pm list packages');
      }
      return { lines };
    case 'dumpsys':
      if (arg === 'battery') {
        if (hasBattery) {
          lines.push('level: 87', 'status: Discharging', 'health: Good');
        } else {
          lines.push('no battery subsystem on this device class (bus-powered hardware)');
        }
      } else if (arg === 'ota') {
        lines.push(
          ctx.firmware
            ? `active_image: ${ctx.firmware.version} (${humanBytes(ctx.firmware.bytes)})\nsha256: ${ctx.firmware.sha256}`
            : 'active_image: stock bench profile (no uploaded firmware attached)'
        );
      } else if (arg === 'net') {
        lines.push(`transport: ${ctx.device?.transport ?? 'bench'}`, `listening_ports: ${ports.join(', ') || 'none'}`);
      } else {
        lines.push(`dumpsys ${arg || 'services'}: 4 services active, twin=${ctx.twin ? ctx.twin.status : 'unlinked'}`);
      }
      return { lines };
    case 'verify-ota':
      if (!ctx.firmware) {
        lines.push('No org firmware selected. Attach an uploaded image in the Firmware Bench panel first.');
      } else {
        lines.push(
          `Image: ${ctx.firmware.version} (${ctx.firmware.id})`,
          `SHA-256: ${ctx.firmware.sha256}`,
          `Storage: ${ctx.firmware.encryptedAtRest ? 'AES-GCM sealed at rest' : 'org-scoped unsealed'}`,
          ctx.secureBoot ? 'Boot policy: avb/dm-verity ENFORCED' : 'Boot policy: WARNING unlocked / orange state'
        );
      }
      return { lines };
    case 'scan-ports':
      lines.push(
        `Probing exposed sockets [${ports.join(', ') || 'none'}]…`,
        ...ports.map((p) => {
          const risky = p === 23 || p === 5555 || p === 80 || p === 1883;
          return `  tcp/${p}  ${risky ? 'WARN (cleartext or remote debug port exposed)' : 'OK (TLS / restricted service)'}`;
        })
      );
      return { lines };
    case 'usb-descriptors':
      lines.push(
        host
          ? `Device Descriptor:`
          : 'Device Descriptor (bench profile — attach a host device to read live VID/PID):',
        `  idVendor / idProduct: ${host?.vid ?? 'bench'} / ${host?.pid ?? 'bench'}`,
        `  bcdDevice: 1.00 · bDeviceClass: ${kind === 'mouse' || kind === 'keyboard' || kind === 'gamepad' ? '0x00 (per-interface HID)' : '0x00 (per-interface)'}`,
        `  iManufacturer: ${host?.manufacturer ?? profileNameOf(ctx)}`,
        `  iSerialNumber: ${host?.serial ?? '(none)'}`,
        `  bNumConfigurations: 1 · bus-powered`,
        `Interface #0: ${ifaceClassOf(kind)}`,
        `  bInterfaceClass: ${ifaceClassCodeOf(kind)} · bInterfaceSubClass: 0x00 · bInterfaceProtocol: 0x00`,
        kind === 'mouse' || kind === 'keyboard' || kind === 'gamepad'
          ? '  Endpoint 1 IN: interrupt · wMaxPacketSize 8 · bInterval 1 (1000 Hz polling)'
          : kind === 'camera'
            ? '  Endpoint 1 IN: isochronous · wMaxPacketSize 3072 · bInterval 1'
            : kind === 'audio'
              ? '  Endpoint 1 IN: isochronous · wMaxPacketSize 196 · bInterval 1 (48 kHz)'
              : kind === 'storage'
                ? '  Endpoint 1 IN/OUT: bulk · wMaxPacketSize 512 (UASP-capable)'
                : '  Endpoint 1 IN: bulk · wMaxPacketSize 512',
        `HID report descriptor: ${hidReportOf(kind)}`
      );
      return { lines };
    case 'sensors':
      if (kind === 'mouse' || kind === 'gamepad') {
        lines.push(
          'sensor: optical flow engine · 26,000 DPI ceiling · 650 IPS max tracking',
          'polling: 1000 Hz interrupt-in · debounce 2 ms · lift-off 1 mm',
          `buttons: ${kind === 'mouse' ? '8-button matrix + macro slots' : '16-button + dual 12-bit sticks'} · reports/second: 1,000`
        );
      } else if (kind === 'keyboard') {
        lines.push('matrix: 104-key scan @ 1 kHz · ghost-suppression diodes OK', 'nkro: full N-key rollover verified (6KRO boot fallback)', 'rgb: controller handshake OK · 1 frame drop in last 60 s');
      } else if (kind === 'camera') {
        lines.push('isp: 1080p@30 · AE converged 210 ms · 0 dropped frames', 'exposure: locked profile S · WDR active', 'ir-cut: filter engaged');
      } else if (kind === 'wifi-adapter') {
        lines.push('radio: 802.11ax dual-band · RSSI -51 dBm · 80 MHz channel', 'wpa: SAE (WPA3) handshake complete · MFP on', 'mimo: 2×2 chain calibration verified');
      } else if (kind === 'ble-device') {
        lines.push('gatt: attribute table mounted · CCCD writes audited', 'smp: LE Secure Connections armed · numeric comparison', 'adv: connectable advertising @ 152.5 ms interval');
      } else if (kind === 'serial') {
        lines.push('uart: 921600 8N1 · FIFO RX 128 bytes · flow control hardware', 'line-state: DTR|RTS asserted · break condition none', 'vendor control: unknown request 0x95 stalling (firmware guard)');
      } else if (kind === 'storage') {
        lines.push('scsi: LUN0 61,865,984 blocks · UASP queue depth 4', 'nvm: spare blocks 7% — wear watch', 'at-rest: AES-256-XTS plausibility check via carved strings');
      } else {
        lines.push(`no class-specific sensor array on this device class (${kind})`, 'firmware idle loop healthy');
      }
      return { lines };
    case 'sepolicy':
      lines.push(
        `enforcing=${ctx.secureBoot ? 1 : 0} adb_over_tcp=${ports.includes(5555) ? 'EXPOSED' : 'disabled'}`,
        ctx.twin ? `twin_backend=${ctx.twin.backend} arch=${ctx.twin.arch}` : 'twin_backend=disconnected'
      );
      return { lines };
    case 'ls':
      lines.push(arg === '/system' || !arg ? 'bin  etc  fonts  lib  priv-app  usr' : `ls: ${arg}: No such file or directory`);
      return { lines };
    case 'cat':
      lines.push(
        arg === '/proc/cpuinfo'
          ? `Processor: ${ctx.profile.soc} (${ctx.profile.arch})\nMemory: ${ctx.profile.ram}`
          : `cat: ${arg || ''}: No such file`
      );
      return { lines };
    case 'install':
      if (!arg) {
        lines.push('usage: install <package>');
        return { lines };
      }
      if (ctx.packages.includes(arg)) {
        lines.push('Failure [INSTALL_FAILED_ALREADY_EXISTS]');
        return { lines };
      }
      lines.push(`Success — ${arg} installed into bench package registry`);
      return { lines, nextPackages: [...ctx.packages, arg] };
    case 'uninstall':
      if (!ctx.packages.includes(arg)) {
        lines.push('Failure [DELETE_FAILED_INTERNAL_ERROR]');
        return { lines };
      }
      lines.push('Success');
      return { lines, nextPackages: ctx.packages.filter((x) => x !== arg) };
    case 'crash':
      lines.push(`Triggering crash marker: ${arg || 'manual fault injection'}…`);
      return { lines, action: 'crash', crashReason: arg || 'manual lab fault injection' };
    case 'reboot':
      lines.push('rebooting bench & resetting transient state…');
      return { lines, action: 'reboot' };
    case '':
      return { lines: [] };
    default:
      lines.push(`${cmd}: command not found (try help)`);
      return { lines };
  }
}

export function buildLabDiagnosticBundle(params: {
  exportedAt: string;
  profile: LabProfile;
  device: DeviceItem | null;
  firmware: FirmwareItem | null;
  run: PipelineRunDoc | null;
  twin: TwinSession | null;
  pentest: EndpointAuditReport | null;
  packages: string[];
  logs: string[];
  shellHist: string[];
  kind?: DeviceKind;
  host?: { vid: string | null; pid: string | null; manufacturer: string | null; serial: string | null } | null;
}) {
  return {
    schema: 'sentinelforge.device-lab.bundle/v1',
    exportedAt: params.exportedAt,
    deviceKind: params.kind ?? params.profile.kind ?? 'unknown',
    hostIdentity: params.host ?? null,
    profile: params.profile,
    attestedDevice: params.device,
    attachedFirmware: params.firmware,
    pipelineRun: params.run,
    digitalTwin: params.twin,
    endpointPosture: params.pentest,
    packages: params.packages,
    recentLogs: params.logs.slice(-80),
    adbTranscript: params.shellHist.slice(-80),
  };
}
