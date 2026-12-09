import { Router } from 'express';
import { spawn } from 'node:child_process';
import { requireAuth } from '../middleware/rbac.js';

const router = Router();

// Native USB enumeration (spec §3 onboarding). Browsers cannot enumerate
// connected devices — WebUSB only surfaces devices the user explicitly granted
// in the picker, which is why a plugged-in phone/hub/HID device was invisible to
// the web page. This API process runs on the same host, so it can ask Windows
// directly: read-only WMI/PnP queries, no driver or device-store mutation, and
// the response carries only names/manufacturers/IDs. Presence in this list is
// NOT ownership — attestation (POST /v1/attestations) stays the legal gate.
//
// Cache 15s: the probe spawns PowerShell (~1-4s) and the UI polls on an
// interval; without the cache a few tabs would pin CPU through repeated spawns
// (same DoS-amplification lesson as the capabilities native probe).

type SysDevice = {
  id: string; // PnP instance id or network interface identifier
  vid: string | null; // lowercase hex, e.g. '0x1a86' (null for non-USB-bus rows)
  pid: string | null;
  name: string;
  manufacturer: string | null;
  serial: string | null; // PnP id tail or MAC / BSSID hint
  status: string | null; // device status, e.g. 'OK' / 'Up'
  problem: number | null; // ConfigManager error code, 0/undefined = healthy
  busKind: 'usb' | 'wireless';
  transport: 'usb' | 'wifi' | 'ble';
  signal?: string | null;
};

let cache: { rows: SysDevice[]; source: string; at: number; note?: string } | null = null;
let connectedCache: { rows: SysDevice[]; source: string; at: number; note?: string } | null = null;
const TTL_MS = 15_000;

const runPs = (script: string, timeoutMs = 9000): Promise<string> =>
  new Promise((resolve, reject) => {
    const child = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { windowsHide: true });
    let out = '';
    child.stdout?.setEncoding('utf8');
    child.stderr?.setEncoding('utf8');
    child.stdout?.on('data', (c: string) => (out += c));
    const timer = setTimeout(() => {
      child.kill('SIGKILL');
      reject(new Error('probe timeout'));
    }, timeoutMs);
    child.on('error', (e) => {
      clearTimeout(timer);
      reject(e);
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      if (code === 0 && out.trim()) resolve(out);
      else reject(new Error(`probe exit ${code ?? 'unknown'}`));
    });
  });

// Primary: Win32_PnPEntity gives Name + Manufacturer + status. Limited to the
// USB\ bus — hubs, MTP phones, HID gear all enumerate there, which is exactly
// what the picker hides.
const CIM_SCRIPT =
  `[Console]::OutputEncoding=[Text.Encoding]::UTF8;` +
  `@(Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like 'USB\\*' } |` +
  ` Sort-Object PNPDeviceID | Select-Object -First 60` +
  ` @{n='id';e={$_.PNPDeviceID}}, @{n='name';e={$_.Name}}, @{n='manufacturer';e={$_.Manufacturer}},` +
  ` @{n='status';e={$_.Status}}, @{n='problem';e={$_.ConfigManagerErrorCode}}) | ConvertTo-Json -Compress`;

// Fallback: Get-PnpDevice is faster but lacks Manufacturer/ConfigManagerErrorCode.
const PNP_SCRIPT =
  `[Console]::OutputEncoding=[Text.Encoding]::UTF8;` +
  `@(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'USB\\*' } |` +
  ` Sort-Object InstanceId | Select-Object -First 60` +
  ` @{n='id';e={$_.InstanceId}}, @{n='name';e={$_.FriendlyName}}, @{n='status';e={$_.Status}}) | ConvertTo-Json -Compress`;

// Combined USB + Wireless (Bluetooth / Wi-Fi) read-only probe in one PowerShell call.
const CONNECTED_SCRIPT =
  `[Console]::OutputEncoding=[Text.Encoding]::UTF8;` +
  `$usb=@(Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like 'USB\\*' } | Sort-Object PNPDeviceID | Select-Object -First 40 @{n='id';e={$_.PNPDeviceID}},@{n='name';e={$_.Name}},@{n='manufacturer';e={$_.Manufacturer}},@{n='status';e={$_.Status}},@{n='problem';e={$_.ConfigManagerErrorCode}});` +
  `$bth=@(Get-CimInstance Win32_PnPEntity | Where-Object { ($_.PNPDeviceID -like 'BTH*' -or $_.PNPDeviceID -like 'BTHENUM\\*') -and $_.Name } | Sort-Object PNPDeviceID | Select-Object -First 25 @{n='id';e={$_.PNPDeviceID}},@{n='name';e={$_.Name}},@{n='manufacturer';e={$_.Manufacturer}},@{n='status';e={$_.Status}},@{n='problem';e={$_.ConfigManagerErrorCode}});` +
  `$wlan=(netsh wlan show interfaces 2>$null | Out-String);` +
  `$ssid='';if($wlan -match 'SSID\\s*:\\s*([^\\r\\n]+)'){$ssid=$Matches[1].Trim()};` +
  `$sig='';if($wlan -match 'Signal\\s*:\\s*([^\\r\\n]+)'){$sig=$Matches[1].Trim()};` +
  `$net=@(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.InterfaceDescription -match 'Wi-Fi|Wireless|WLAN|802\\.11|Bluetooth' -or $_.Name -match 'Wi-Fi|WLAN|Bluetooth' } | Select-Object -First 12 @{n='id';e={$_.InterfaceGuid}},@{n='name';e={$_.Name}},@{n='manufacturer';e={$_.InterfaceDescription}},@{n='status';e={$_.Status}},@{n='mac';e={$_.MacAddress}},@{n='speed';e={$_.LinkSpeed}});` +
  `@{usb=$usb;bth=$bth;net=$net;ssid=$ssid;sig=$sig} | ConvertTo-Json -Depth 4 -Compress`;

const parsePnpRow = (
  r: Record<string, unknown>,
  busKind: 'usb' | 'wireless',
  transport: 'usb' | 'wifi' | 'ble',
): SysDevice[] => {
  const id = String(r.id ?? '');
  if (!id) return [];
  const vid = /VID_([0-9A-Fa-f]{4})/.exec(id);
  const pid = /PID_([0-9A-Fa-f]{4})/.exec(id);
  const tail = id.split('\\').slice(2).join('\\');
  return [
    {
      id,
      vid: vid ? '0x' + vid[1].toLowerCase() : null,
      pid: pid ? '0x' + pid[1].toLowerCase() : null,
      name: String(r.name ?? '').trim() || '(unnamed device)',
      manufacturer: r.manufacturer ? String(r.manufacturer).trim() || null : null,
      serial: tail || null,
      status: r.status ? String(r.status) : null,
      problem: typeof r.problem === 'number' ? r.problem : null,
      busKind,
      transport,
      signal: null,
    },
  ];
};

const parse = (raw: string): SysDevice[] => {
  let j: unknown;
  try {
    j = JSON.parse(raw);
  } catch {
    return [];
  }
  const arr = Array.isArray(j) ? j : j && typeof j === 'object' ? [j] : [];
  return (arr as Array<Record<string, unknown>>).flatMap((r) => parsePnpRow(r, 'usb', 'usb'));
};

const parseConnected = (raw: string): SysDevice[] => {
  let j: Record<string, unknown>;
  try {
    j = JSON.parse(raw) as Record<string, unknown>;
  } catch {
    return [];
  }
  const toArr = (v: unknown): Array<Record<string, unknown>> =>
    Array.isArray(v) ? (v as Array<Record<string, unknown>>) : v && typeof v === 'object' ? [v as Record<string, unknown>] : [];
  const usbRows = toArr(j.usb).flatMap((r) => parsePnpRow(r, 'usb', 'usb'));
  const bthRows = toArr(j.bth).flatMap((r) => parsePnpRow(r, 'wireless', 'ble'));
  const ssid = typeof j.ssid === 'string' && j.ssid ? j.ssid : null;
  const sig = typeof j.sig === 'string' && j.sig ? j.sig : null;
  const netRows: SysDevice[] = toArr(j.net).flatMap((r) => {
    const id = String(r.id ?? r.name ?? '');
    if (!id) return [];
    const desc = String(r.manufacturer ?? r.name ?? 'Wireless Adapter');
    const isBtNet = /bluetooth/i.test(desc) || /bluetooth/i.test(String(r.name ?? ''));
    const status = String(r.status ?? '');
    const activeWifi = !isBtNet && status.toLowerCase() === 'up';
    const label = activeWifi && ssid ? `${String(r.name)} · SSID "${ssid}"` : String(r.name ?? desc);
    return [
      {
        id: `net:${id}`,
        vid: null,
        pid: null,
        name: label,
        manufacturer: desc,
        serial: r.mac ? String(r.mac) : null,
        status: activeWifi ? 'OK' : status || null,
        problem: null,
        busKind: 'wireless',
        transport: isBtNet ? 'ble' : 'wifi',
        signal: activeWifi && sig ? `${sig}${r.speed ? ` · ${String(r.speed)}` : ''}` : r.speed ? String(r.speed) : null,
      },
    ];
  });
  return [...usbRows, ...netRows, ...bthRows];
};

// GET /v1/system/usb-devices — devices Windows currently enumerates on the USB
// bus of this host. Auth-scoped (it reveals the operator's local hardware);
// read-only; cached. Non-Windows hosts get an honest note, not a fake list.
router.get('/usb-devices', requireAuth, async (_req, res) => {
  if (cache && Date.now() - cache.at <= TTL_MS) {
    return res.json({ ok: true, source: cache.source, cached: true, ttlMs: TTL_MS, devices: cache.rows, note: cache.note });
  }
  let rows: SysDevice[] = [];
  let source = 'none';
  let note: string | undefined;
  if (process.platform === 'win32') {
    try {
      rows = parse(await runPs(CIM_SCRIPT));
      source = 'win32-cim';
    } catch {
      try {
        rows = parse(await runPs(PNP_SCRIPT));
        source = 'win32-pnp';
      } catch {
        note = 'Windows device probe failed on this host — register the target manually below.';
      }
    }
  } else {
    note = 'Native USB detection is Windows-only in this build — register via manual registration.';
  }
  cache = { rows, source, at: Date.now(), note };
  res.json({ ok: true, source, cached: false, ttlMs: TTL_MS, devices: rows, note });
});

// GET /v1/system/connected-devices — unified read-only host probe for both
// USB-bus hardware and Wireless (Wi-Fi + Bluetooth / BLE) radios/peripherals.
router.get('/connected-devices', requireAuth, async (_req, res) => {
  const countsFor = (rows: SysDevice[]) => ({
    usb: rows.filter((d) => d.busKind === 'usb').length,
    wireless: rows.filter((d) => d.busKind === 'wireless').length,
    total: rows.length,
  });

  if (connectedCache && Date.now() - connectedCache.at <= TTL_MS) {
    return res.json({
      ok: true,
      source: connectedCache.source,
      cached: true,
      ttlMs: TTL_MS,
      devices: connectedCache.rows,
      counts: countsFor(connectedCache.rows),
      note: connectedCache.note,
    });
  }

  let rows: SysDevice[] = [];
  let source = 'none';
  let note: string | undefined;
  if (process.platform === 'win32') {
    try {
      rows = parseConnected(await runPs(CONNECTED_SCRIPT));
      source = 'win32-usb+wireless';
    } catch {
      try {
        rows = parse(await runPs(CIM_SCRIPT));
        source = 'win32-cim';
      } catch {
        note = 'Windows USB & Wireless device probe unavailable — use WebUSB/Web Bluetooth pairing or manual registration.';
      }
    }
  } else {
    note = 'Host PnP discovery runs on Windows local agents; use WebUSB, Web Bluetooth, or manual device registration.';
  }

  connectedCache = { rows, source, at: Date.now(), note };
  res.json({
    ok: true,
    source,
    cached: false,
    ttlMs: TTL_MS,
    devices: rows,
    counts: countsFor(rows),
    note,
  });
});

export default router;
