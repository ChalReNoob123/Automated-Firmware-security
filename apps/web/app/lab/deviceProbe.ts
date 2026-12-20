// Browser hardware probe for the Device Lab.
//
// Real connected devices are enumerated from the host through the WebUSB,
// WebHID, Web Serial and Web Bluetooth APIs where the browser exposes them.
// `getDevices()` only returns devices the user has already granted (no prompt);
// the optional request helpers call the chooser APIs, which must be invoked
// from a user gesture. Results are merged with the server PnP probe
// (/v1/system/connected-devices) and every row carries its detection source so
// the bench can show where the identity came from.

import { classifyHostDevice, type DeviceKind } from './deviceClassifier';

export type ProbeSource = 'webusb' | 'webhid' | 'webserial' | 'webbluetooth';

export type ProbedDevice = {
  id: string;
  vid: string | null;
  pid: string | null;
  name: string;
  manufacturer: string | null;
  serial: string | null;
  status: string | null;
  busKind: 'usb' | 'wireless';
  transport: 'usb' | 'wifi' | 'ble';
  signal: string | null;
  usbClass?: number | null;
  source: ProbeSource;
};

type WebUsbLike = {
  getDevices?: () => Promise<WebUsbDeviceLike[]>;
  requestDevice?: (opts: { filters: { vendorId?: number; productId?: number; classCode?: number }[] }) => Promise<WebUsbDeviceLike>;
};
type WebUsbDeviceLike = {
  vendorId?: number;
  productId?: number;
  productName?: string;
  manufacturerName?: string;
  serialNumber?: string;
  deviceClass?: number;
  configurations?: { interfaces?: { alternate?: { interfaceClass?: number } }[] }[];
};
type WebHidLike = {
  getDevices?: () => Promise<WebHidDeviceLike[]>;
  requestDevice?: (opts: { filters: { vendorId?: number; usagePage?: number; usage?: number }[] }) => Promise<WebHidDeviceLike[]>;
};
type WebHidDeviceLike = {
  vendorId?: number;
  productId?: number;
  productName?: string;
  collections?: { usagePage?: number; usage?: number }[];
};
type WebSerialPortLike = { getInfo?: () => { usbVendorId?: number; usbProductId?: number } };
type WebSerialLike = {
  getPorts?: () => Promise<WebSerialPortLike[]>;
  requestPort?: (opts: { filters: { usbVendorId?: number; usbProductId?: number }[] }) => Promise<WebSerialPortLike>;
};
type WebBluetoothDeviceLike = { id?: string; name?: string; gatt?: { connected?: boolean } };
type WebBluetoothLike = {
  getDevices?: () => Promise<WebBluetoothDeviceLike[]>;
  requestDevice?: (opts: { acceptAllDevices?: boolean; optionalServices?: string[] }) => Promise<WebBluetoothDeviceLike>;
};

type NavigatorWithHardware = Navigator & {
  usb?: WebUsbLike;
  hid?: WebHidLike;
  serial?: WebSerialLike;
  bluetooth?: WebBluetoothLike;
};

function hex(n: number | undefined | null): string | null {
  return typeof n === 'number' && Number.isFinite(n) ? `0x${n.toString(16).padStart(4, '0')}` : null;
}

/** USB-IF base class code → bench kind. Vendor-specific (0xff) falls back to name/VID. */
export function classifyUsbClass(usbClass: number | null | undefined, usbSubclass?: number | null): DeviceKind | null {
  if (typeof usbClass !== 'number') return null;
  switch (usbClass) {
    case 0x01:
    case 0x10:
      return 'audio';
    case 0x02:
    case 0x0a:
      return 'serial';
    case 0x03:
      return 'keyboard';
    case 0x06:
      return 'camera';
    case 0x07:
      return 'storage';
    case 0x08:
      return 'storage';
    case 0x09:
      return 'hub';
    case 0x0e:
      return 'camera';
    case 0xe0:
      // 0x01 = Bluetooth primary controller, 0x02 = UWB radio controller.
      return usbSubclass === 0x02 ? 'wifi-adapter' : 'ble-device';
    default:
      return null;
  }
}

function firstInterfaceClass(dev: WebUsbDeviceLike): number | null {
  if (typeof dev.deviceClass === 'number' && dev.deviceClass !== 0) return dev.deviceClass;
  for (const cfg of dev.configurations ?? []) {
    for (const iface of cfg.interfaces ?? []) {
      const cls = iface.alternate?.interfaceClass;
      if (typeof cls === 'number' && cls !== 0) return cls;
    }
  }
  return null;
}

function bluetoothUsageKind(dev: WebHidDeviceLike): DeviceKind | null {
  // HID generic desktop page (0x01): 0x02 mouse, 0x06 keyboard, 0x05 gamepad, 0x04 joystick.
  for (const col of dev.collections ?? []) {
    if (col.usagePage === 0x01) {
      if (col.usage === 0x02) return 'mouse';
      if (col.usage === 0x06) return 'keyboard';
      if (col.usage === 0x05 || col.usage === 0x04) return 'gamepad';
    }
    if (col.usagePage === 0x0c) return 'audio';
  }
  return null;
}

function makeRow(
  source: ProbeSource,
  parts: {
    id: string;
    vid: string | null;
    pid: string | null;
    name: string;
    manufacturer: string | null;
    serial: string | null;
    usbClass?: number | null;
    busKind?: 'usb' | 'wireless';
    transport?: 'usb' | 'wifi' | 'ble';
  },
): ProbedDevice {
  return {
    id: parts.id,
    vid: parts.vid,
    pid: parts.pid,
    name: parts.name,
    manufacturer: parts.manufacturer,
    serial: parts.serial,
    status: 'detected',
    busKind: parts.busKind ?? 'usb',
    transport: parts.transport ?? 'usb',
    signal: null,
    usbClass: parts.usbClass ?? null,
    source,
  };
}

function rowKey(d: Pick<ProbedDevice, 'vid' | 'pid' | 'name' | 'source'>): string {
  return `${d.source}|${d.vid ?? ''}|${d.pid ?? ''}|${d.name}`;
}

/** Passive enumeration: only already-granted devices, no permission prompt. */
export async function enumerateBrowserDevices(): Promise<ProbedDevice[]> {
  if (typeof navigator === 'undefined') return [];
  const nav = navigator as NavigatorWithHardware;
  const rows: ProbedDevice[] = [];

  try {
    const list = (await nav.usb?.getDevices?.()) ?? [];
    for (const dev of list) {
      const vid = hex(dev.vendorId);
      const pid = hex(dev.productId);
      const ifaceClass = firstInterfaceClass(dev);
      const name = dev.productName?.trim() || (ifaceClass != null ? `USB Device (class 0x${ifaceClass.toString(16).padStart(2, '0')})` : 'USB Device');
      rows.push(
        makeRow('webusb', {
          id: `webusb:${vid ?? '?'}:${pid ?? '?'}:${dev.serialNumber ?? name}`,
          vid,
          pid,
          name,
          manufacturer: dev.manufacturerName ?? null,
          serial: dev.serialNumber ?? null,
          usbClass: ifaceClass,
        }),
      );
    }
  } catch {
    // Permission/security errors simply mean no WebUSB rows.
  }

  try {
    const hid = (await nav.hid?.getDevices?.()) ?? [];
    for (const dev of hid) {
      const vid = hex(dev.vendorId);
      const pid = hex(dev.productId);
      const usageKind = bluetoothUsageKind(dev);
      const name = dev.productName?.trim() || (usageKind ? `HID ${usageKind}` : 'HID Device');
      rows.push(
        makeRow('webhid', {
          id: `webhid:${vid ?? '?'}:${pid ?? '?'}:${name}`,
          vid,
          pid,
          name,
          manufacturer: null,
          serial: null,
          usbClass: 0x03,
          transport: usageKind === 'gamepad' ? 'usb' : 'usb',
        }),
      );
    }
  } catch {
    // ignore
  }

  try {
    const ports = (await nav.serial?.getPorts?.()) ?? [];
    for (const port of ports) {
      const info = port.getInfo?.() ?? {};
      const vid = hex(info.usbVendorId);
      const pid = hex(info.usbProductId);
      rows.push(
        makeRow('webserial', {
          id: `webserial:${vid ?? '?'}:${pid ?? '?'}:${rows.length}`,
          vid,
          pid,
          name: 'USB Serial Port',
          manufacturer: null,
          serial: null,
          usbClass: 0x02,
        }),
      );
    }
  } catch {
    // ignore
  }

  try {
    const ble = (await nav.bluetooth?.getDevices?.()) ?? [];
    for (const dev of ble) {
      const name = dev.name?.trim() || 'BLE Peripheral';
      rows.push(
        makeRow('webbluetooth', {
          id: `webbluetooth:${dev.id ?? name}`,
          vid: null,
          pid: null,
          name,
          manufacturer: null,
          serial: null,
          busKind: 'wireless',
          transport: 'ble',
        }),
      );
    }
  } catch {
    // ignore
  }

  return rows;
}

/**
 * User-gesture permission prompts for whichever browser APIs are present.
 * Each chooser is independent; a user dismissing one does not abort the rest.
 */
export async function requestBrowserDevices(): Promise<ProbedDevice[]> {
  if (typeof navigator === 'undefined') return [];
  const nav = navigator as NavigatorWithHardware;

  const tasks: Promise<void>[] = [];
  if (nav.usb?.requestDevice) {
    tasks.push(
      nav.usb
        .requestDevice({ filters: [{ classCode: 0x03 }, { classCode: 0x08 }, { classCode: 0x0e }, { classCode: 0x02 }, { classCode: 0x01 }, { classCode: 0x09 }, { classCode: 0xe0 }] })
        .then(() => undefined)
        .catch(() => undefined),
    );
  }
  if (nav.hid?.requestDevice) {
    tasks.push(
      nav.hid
        .requestDevice({ filters: [{ usagePage: 0x01 }, { usagePage: 0x0c }, { usagePage: 0xff00 }] })
        .then(() => undefined)
        .catch(() => undefined),
    );
  }
  if (nav.serial?.requestPort) {
    tasks.push(
      nav.serial
        .requestPort({ filters: [] })
        .then(() => undefined)
        .catch(() => undefined),
    );
  }
  if (nav.bluetooth?.requestDevice) {
    tasks.push(
      nav.bluetooth
        .requestDevice({ acceptAllDevices: true })
        .then(() => undefined)
        .catch(() => undefined),
    );
  }
  // Run choosers sequentially so the browser doesn't stack permission prompts.
  for (const task of tasks) await task;
  return enumerateBrowserDevices();
}

/** Merge probed browser rows into the host list, preferring server rows for the same device. */
export function mergeProbedDevices<T extends { vid?: string | null; pid?: string | null; name?: string | null; source?: string | null }>(
  existing: T[],
  probed: ProbedDevice[],
): T[] {
  const out = [...existing];
  const seen = new Set(existing.map((d) => `${(d.vid ?? '').toLowerCase()}|${(d.pid ?? '').toLowerCase()}|${(d.name ?? '').trim().toLowerCase()}`));
  for (const p of probed) {
    const key = `${(p.vid ?? '').toLowerCase()}|${(p.pid ?? '').toLowerCase()}|${p.name.trim().toLowerCase()}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p as unknown as T);
  }
  return out;
}

/** Kind for a ProbedDevice using USB class code first, then classifier rules. */
export function classifyProbedDevice(d: ProbedDevice): DeviceKind {
  const cls = d.usbClass ?? (d.source === 'webhid' ? 0x03 : d.source === 'webserial' ? 0x02 : null);
  const byName = classifyHostDevice({ ...d, usbClass: null });
  if (byName !== 'unknown') return byName;
  return classifyHostDevice({ ...d, usbClass: cls });
}

/** Short source label shown in the Device Lab identity row. */
export function probeSourceLabel(source: string | null | undefined): string {
  switch (source) {
    case 'webusb':
      return 'WebUSB';
    case 'webhid':
      return 'WebHID';
    case 'webserial':
      return 'Web Serial';
    case 'webbluetooth':
      return 'Web Bluetooth';
    default:
      return source ? source.toUpperCase() : 'HOST';
  }
}
