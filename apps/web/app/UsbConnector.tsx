'use client';
import { useEffect, useState } from 'react';
import { Card, Badge, Empty, Code, glassGlow } from './components/ui';
import ProcessBanner from './components/ProcessBanner';
import CveVerifyPanel from './components/CveVerifyPanel';
import ManualCommandPanel from './components/ManualCommandPanel';
import MultiPageWorkspace from './components/MultiPageWorkspace';
import { apiFetch, getAccess } from './lib/auth';
import { fmtUtcDate } from './lib/time';

// Connected Hardware Onboarding (USB + Wireless):
// Combines three live paths so BOTH USB and Wireless (Wi-Fi / Bluetooth / BLE /
// Zigbee / Z-Wave) hardware appear cleanly in one aesthetic matrix:
//   1. Browser WebUSB (`navigator.usb`) + Web Bluetooth (`navigator.bluetooth`)
//   2. Host PnP + WLAN / Bluetooth radio probe (`GET /v1/system/connected-devices`)
//   3. Attested org device fleet (`GET /v1/devices`) cross-linked to uploaded firmware

type WebUsbDevice = {
  vendorId: number;
  productId: number;
  productName?: string;
  manufacturerName?: string;
  serialNumber?: string;
  usbVersionMajor: number;
  usbVersionMinor: number;
  usbVersionSubminor: number;
  configuration?: unknown;
  open(): Promise<void>;
  selectConfiguration(n: number): Promise<void>;
  claimInterface(n: number): Promise<void>;
};

type SysDevice = {
  id: string;
  vid: string | null;
  pid: string | null;
  name: string;
  manufacturer: string | null;
  serial: string | null;
  status: string | null;
  problem: number | null;
  busKind?: 'usb' | 'wireless';
  transport?: 'usb' | 'wifi' | 'ble';
  signal?: string | null;
};

type SelDevice = {
  source: 'usb' | 'bluetooth' | 'native';
  transport: 'usb' | 'wifi' | 'ble';
  vendorId: number;
  productId: number;
  productName?: string;
  manufacturerName?: string;
  serialNumber?: string;
  usbVersion?: string;
  instanceId?: string;
  problem?: number;
  signal?: string | null;
};

type RegDevice = { id: string; name: string; transport: string; fingerprint: string | null; created_at?: string };
type FirmwareMini = { id: string; version: string; deviceId?: string | null };
type QuickHuntHit = {
  riskScore: number;
  posture: string;
  persistedFindingsCount: number;
  binaryMatrix?: {
    pie: boolean | null;
    nxStack: boolean | null;
    relro: boolean | null;
    overallEntropy: number;
    suspiciousPacking: boolean;
  } | null;
  taintPaths?: { source: string; sink: string; path: string[]; sanitized: boolean }[];
  protocolHits?: { protocol: string; execs: number; findings: number }[];
  killChainStages?: { stage: string; vector: string; confidence: string; severity: string; cvssV4: number }[];
  confirmedCves?: { cveId: string; cwe: string; matchKind: string; confirmedZeroDay: boolean }[];
  keyStorage?: { storage: string; detail: string } | null;
  candidates: { id: string; findingId?: string; title: string; severity: string; cvssV4: number }[];
};

type FleetRow = {
  deviceId: string;
  firmwareCount: number;
  openFindingsCount: number;
  criticalFindingsCount: number;
  attackSurfaceScore: number;
};

function identifyChipset(name: string, vid?: string | null): string | null {
  const s = `${name} ${vid ?? ''}`.toLowerCase();
  if (s.includes('18d1') || s.includes('adb') || s.includes('pixel') || s.includes('android')) return 'Android ADB / Fastboot';
  if (s.includes('05c6') || s.includes('qualcomm')) return 'Qualcomm EDL / Diag';
  if (s.includes('303a') || s.includes('10c4') || s.includes('cp210') || s.includes('ch340') || s.includes('ftdi') || s.includes('0403') || s.includes('1a86')) return 'Serial / UART Bridge';
  if (s.includes('0483') || s.includes('1366') || s.includes('segger') || s.includes('jtag')) return 'SWD / JTAG Probe';
  if (s.includes('wi-fi') || s.includes('wlan') || s.includes('802.11')) return 'WLAN 802.11 Radio';
  if (s.includes('bluetooth') || s.includes('ble') || s.includes('bth')) return 'Bluetooth / BLE Link';
  return null;
}

const hex4 = (n: number) => '0x' + n.toString(16).padStart(4, '0');
const hex = (h: string) => '0x' + h.replace('0x', '').toLowerCase().padStart(4, '0');
const TRANSPORTS = ['usb', 'wifi', 'ble', 'zigbee', 'zwave', 'uart', 'jtag'] as const;
const WIRELESS_TRANSPORTS = new Set(['wifi', 'ble', 'zigbee', 'zwave']);

export default function UsbConnector({ onAttested }: { onAttested?: (attId: string, deviceId: string) => void }) {
  const [supported, setSupported] = useState<boolean | null>(null);
  const [btSupported, setBtSupported] = useState<boolean>(false);
  const [device, setDevice] = useState<SelDevice | null>(null);
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [registered, setRegistered] = useState<RegDevice[] | null>(null);
  const [firmwareMap, setFirmwareMap] = useState<Record<string, FirmwareMini>>({});
  const [native, setNative] = useState<SysDevice[] | null>(null);
  const [nativeSrc, setNativeSrc] = useState('');
  const [nativeNote, setNativeNote] = useState('');
  const [manual, setManual] = useState(false);
  const [name, setName] = useState('');
  const [basis, setBasis] = useState('');
  const [mName, setMName] = useState('');
  const [mTransport, setMTransport] = useState<string>('wifi');
  const [mFp, setMFp] = useState('');
  const [mBasis, setMBasis] = useState('');
  const [busy, setBusy] = useState(false);
  const [huntingId, setHuntingId] = useState('');
  const [sweeping, setSweeping] = useState(false);
  const [huntResults, setHuntResults] = useState<Record<string, QuickHuntHit>>({});
  const [fleetMap, setFleetMap] = useState<Record<string, FleetRow>>({});
  const [busFilter, setBusFilter] = useState<'all' | 'usb' | 'wireless'>('all');
  const [searchQ, setSearchQ] = useState('');
  const [err, setErr] = useState('');
  const [done, setDone] = useState('');

  const usb = () =>
    (navigator as unknown as { usb: { requestDevice(o: unknown): Promise<WebUsbDevice>; getDevices(): Promise<WebUsbDevice[]> } }).usb;

  const pickDevice = async (d: WebUsbDevice, source: 'usb' | 'native' = 'usb') => {
    try {
      await d.open();
      if (d.configuration === undefined) await d.selectConfiguration(1);
      try {
        await d.claimInterface(0);
      } catch {
        /* composite/hub devices refuse claim — descriptors still readable */
      }
    } catch {
      /* already open or locked by OS — descriptors still readable */
    }
    setDevice({
      source,
      transport: 'usb',
      vendorId: d.vendorId,
      productId: d.productId,
      productName: d.productName,
      manufacturerName: d.manufacturerName,
      serialNumber: d.serialNumber,
      usbVersion: `${d.usbVersionMajor}.${d.usbVersionMinor}${d.usbVersionSubminor}`,
    });
    if (!name && d.productName) setName(d.productName);
  };

  const attachNative = (d: SysDevice) => {
    const tr: 'usb' | 'wifi' | 'ble' = d.transport ?? (d.busKind === 'wireless' ? 'wifi' : 'usb');
    setDevice({
      source: 'native',
      transport: tr,
      vendorId: d.vid ? parseInt(d.vid, 16) : 0,
      productId: d.pid ? parseInt(d.pid, 16) : 0,
      productName: d.name,
      manufacturerName: d.manufacturer ?? undefined,
      serialNumber: d.serial ?? undefined,
      instanceId: d.id,
      problem: d.problem ?? undefined,
      signal: d.signal ?? null,
    });
    setName(d.name === '(unnamed device)' ? '' : d.name);
    setErr('');
  };

  const loadRegistered = async () => {
    try {
      const [r, fwRes, flRes] = await Promise.all([
        apiFetch('/v1/devices'),
        apiFetch('/v1/firmware'),
        apiFetch('/v1/ops/zero-day/fleet').catch(() => null),
      ]);
      if (r.status === 401) {
        setSignedIn(false);
        setRegistered(null);
        return;
      }
      if (r.ok) {
        const j = (await r.json()) as { devices?: RegDevice[] };
        setRegistered(Array.isArray(j.devices) ? j.devices : []);
      }
      if (fwRes.ok) {
        const fj = (await fwRes.json()) as { firmware?: FirmwareMini[] };
        const map: Record<string, FirmwareMini> = {};
        for (const fw of fj.firmware ?? []) {
          if (fw.deviceId && !map[fw.deviceId]) map[fw.deviceId] = fw;
        }
        setFirmwareMap(map);
      }
      if (flRes && flRes.ok) {
        const fl = (await flRes.json()) as { devices?: FleetRow[] };
        const fmap: Record<string, FleetRow> = {};
        for (const row of fl.devices ?? []) fmap[row.deviceId] = row;
        setFleetMap(fmap);
      }
    } catch {
      setRegistered(null);
    }
  };

  const loadNative = async () => {
    try {
      let r = await apiFetch('/v1/system/connected-devices');
      if (r.status === 404) {
        r = await apiFetch('/v1/system/usb-devices');
      }
      if (r.status === 401) {
        setSignedIn(false);
        setNative(null);
        return;
      }
      if (!r.ok) {
        const j = (await r.json().catch(() => ({}))) as { error?: string };
        setNativeNote(j.error ?? 'System probe unavailable');
        setNative(null);
        return;
      }
      const j = (await r.json()) as { devices?: SysDevice[]; source?: string; note?: string };
      setNative(Array.isArray(j.devices) ? j.devices : []);
      setNativeSrc(j.source ?? '');
      setNativeNote(j.note ?? '');
    } catch {
      setNativeNote('System probe unreachable — is the API running?');
      setNative(null);
    }
  };

  useEffect(() => {
    const hasUsb = 'usb' in navigator;
    const hasBt = 'bluetooth' in navigator;
    setSupported(hasUsb && window.isSecureContext);
    setBtSupported(hasBt && window.isSecureContext);
    getAccess().then(async (t) => {
      setSignedIn(!!t);
      if (t) {
        void loadRegistered();
        void loadNative();
      }
      if (hasUsb) {
        try {
          const ds = await usb().getDevices();
          if (ds[0]) void pickDevice(ds[0]);
        } catch {
          /* paired devices at browser level; non-fatal */
        }
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (signedIn !== true) return;
    const pull = () => {
      if (document.visibilityState === 'visible') void loadNative();
    };
    const iv = setInterval(pull, 12_000);
    document.addEventListener('visibilitychange', pull);
    return () => {
      clearInterval(iv);
      document.removeEventListener('visibilitychange', pull);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [signedIn]);

  const connect = async () => {
    setErr('');
    setDone('');
    try {
      const d = await usb().requestDevice({ filters: [] });
      await pickDevice(d);
    } catch (e) {
      if ((e as Error).name === 'NotFoundError') return;
      setErr('USB: ' + (e as Error).message);
    }
  };

  const connectBluetooth = async () => {
    setErr('');
    setDone('');
    try {
      const bt = (navigator as unknown as {
        bluetooth: { requestDevice(o: unknown): Promise<{ id: string; name?: string }> };
      }).bluetooth;
      const d = await bt.requestDevice({ acceptAllDevices: true });
      setDevice({
        source: 'bluetooth',
        transport: 'ble',
        vendorId: 0,
        productId: 0,
        productName: d.name || 'Wireless BLE Target',
        manufacturerName: 'Web Bluetooth Radio',
        serialNumber: d.id,
        instanceId: `ble:${d.id}`,
      });
      if (!name) setName(d.name || `ble-${d.id.slice(0, 6)}`);
    } catch (e) {
      if ((e as Error).name === 'NotFoundError') return;
      setErr('Wireless BLE: ' + (e as Error).message);
    }
  };

  const post = async (path: string, body: unknown) => {
    const r = await apiFetch(path, { method: 'POST', body: JSON.stringify(body) });
    const j = (await r.json().catch(() => ({}))) as { error?: string };
    if (r.status === 401) {
      setSignedIn(false);
      throw new Error('Session expired — sign in at /login, then retry.');
    }
    if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
    return j as { id: string };
  };

  const register = async () => {
    if (!device || !name.trim() || !basis.trim()) {
      setErr('Device, name and legal basis are all required.');
      return;
    }
    setBusy(true);
    setErr('');
    setDone('');
    try {
      const fp =
        device.vendorId || device.productId
          ? `${hex4(device.vendorId)}:${hex4(device.productId)}`
          : device.serialNumber || device.instanceId || undefined;
      const dev = await post('/v1/devices', {
        name: name.trim(),
        transport: device.transport,
        ...(fp ? { fingerprint: fp } : {}),
      });
      const hwTag =
        device.source === 'native'
          ? `[${device.transport} ${device.instanceId ?? ''} ${device.signal ?? ''}]`.trim()
          : device.source === 'bluetooth'
            ? `[ble ${device.instanceId ?? ''}]`
            : `[usb ${hex4(device.vendorId)}:${hex4(device.productId)}${device.serialNumber ? ' s/n ' + device.serialNumber : ''}]`;
      const att = (await post('/v1/attestations', {
        deviceId: dev.id,
        scope: 'firmware-extract,emulate,fuzz',
        legalBasis: `${basis.trim()} ${hwTag}`,
      })) as { id: string };
      localStorage.setItem('sf_att', att.id);
      setSignedIn(true);
      setDone(`Registered + attested (${device.transport.toUpperCase()}). Attestation ${att.id} saved — Device Lab & Emulator are unlocked.`);
      onAttested?.(att.id, dev.id);
      await loadRegistered();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const registerManual = async () => {
    if (!mName.trim() || !mBasis.trim()) {
      setErr('Name and legal basis are required for manual registration.');
      return;
    }
    setBusy(true);
    setErr('');
    setDone('');
    try {
      const dev = await post('/v1/devices', {
        name: mName.trim(),
        transport: mTransport,
        ...(mFp.trim() ? { fingerprint: mFp.trim() } : {}),
      });
      const att = (await post('/v1/attestations', {
        deviceId: dev.id,
        scope: 'firmware-extract,emulate,fuzz',
        legalBasis: `${mBasis.trim()} [manual registration · ${mTransport}]`,
      })) as { id: string };
      localStorage.setItem('sf_att', att.id);
      setDone(`Registered + attested (${att.id}). Device Lab & Emulator are now unlocked.`);
      setManual(false);
      setMName('');
      setMFp('');
      setMBasis('');
      await loadRegistered();
      onAttested?.(att.id, dev.id);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const mintAttestationFor = async (dev: RegDevice) => {
    setErr('');
    setDone('');
    setBusy(true);
    try {
      const r = await apiFetch('/v1/attestations', {
        method: 'POST',
        body: JSON.stringify({
          deviceId: dev.id,
          scope: 'firmware-extract,emulate,fuzz',
          legalBasis: `owner-authorized-device-audit:${dev.name}`,
        }),
      });
      const j = (await r.json()) as { id?: string; error?: string };
      if (!r.ok || !j.id) throw new Error(j.error ?? `Attestation HTTP ${r.status}`);
      localStorage.setItem('sf_att', j.id);
      localStorage.setItem('sf_device_id', dev.id);
      setDone(`Fresh attestation (${j.id.slice(0, 8)}…) scoped to ${dev.name}.`);
      onAttested?.(j.id, dev.id);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const runQuickZeroDayHunt = async (dev: RegDevice) => {
    const attId = localStorage.getItem('sf_att') || '';
    if (!attId) {
      setErr('Attestation required — click "Attest" on any device card or register a device first.');
      return;
    }
    setErr('');
    setDone('');
    setHuntingId(dev.id);
    try {
      const fw = firmwareMap[dev.id];
      const r = await apiFetch('/v1/ops/zero-day/hunt', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          deviceId: dev.id,
          ...(fw ? { firmwareId: fw.id } : {}),
          persistFindings: true,
        }),
      });
      const j = (await r.json()) as QuickHuntHit & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `Zero-Day Hunt HTTP ${r.status}`);
      setHuntResults((prev) => ({ ...prev, [dev.id]: j }));
      setDone(`Zero-Day Hunt complete for ${dev.name}: ${j.candidates.length} candidate(s), risk ${j.riskScore}/100.`);
      void loadRegistered();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setHuntingId('');
    }
  };

  const sweepFleetZeroDays = async () => {
    const attId = localStorage.getItem('sf_att') || '';
    if (!attId) {
      setErr('Attestation required before sweeping fleet.');
      return;
    }
    if (!registered?.length) return;
    setSweeping(true);
    setErr('');
    setDone('');
    try {
      let totalHits = 0;
      for (const dev of registered.slice(0, 5)) {
        const fw = firmwareMap[dev.id];
        const r = await apiFetch('/v1/ops/zero-day/hunt', {
          method: 'POST',
          headers: { 'x-attestation-id': attId },
          body: JSON.stringify({
            deviceId: dev.id,
            ...(fw ? { firmwareId: fw.id } : {}),
            persistFindings: true,
          }),
        });
        if (r.ok) {
          const j = (await r.json()) as QuickHuntHit;
          totalHits += j.candidates.length;
          setHuntResults((prev) => ({ ...prev, [dev.id]: j }));
        }
      }
      setDone(`Fleet Sweep completed across ${Math.min(5, registered.length)} device(s): ${totalHits} zero-day candidate(s).`);
      void loadRegistered();
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setSweeping(false);
    }
  };

  const needle = searchQ.trim().toLowerCase();
  const matchesFilter = (itemName: string, isWireless: boolean) => {
    if (busFilter === 'usb' && isWireless) return false;
    if (busFilter === 'wireless' && !isWireless) return false;
    if (needle && !itemName.toLowerCase().includes(needle)) return false;
    return true;
  };
  const usbDevices = (native ?? []).filter((d) => (d.busKind ?? 'usb') === 'usb' && matchesFilter(`${d.name} ${d.vid ?? ''} ${d.manufacturer ?? ''}`, false));
  const wirelessDevices = (native ?? []).filter((d) => d.busKind === 'wireless' && matchesFilter(`${d.name} ${d.manufacturer ?? ''} ${d.signal ?? ''}`, true));
  const regUsb = (registered ?? []).filter((d) => !WIRELESS_TRANSPORTS.has(d.transport));
  const regWireless = (registered ?? []).filter((d) => WIRELESS_TRANSPORTS.has(d.transport));
  const shownRegistered = (registered ?? []).filter((d) => matchesFilter(`${d.name} ${d.transport} ${d.fingerprint ?? ''}`, WIRELESS_TRANSPORTS.has(d.transport)));

  if (supported === null) {
    return (
      <Card>
        <p style={{ color: '#64748b', fontSize: 13, letterSpacing: 2 }}>PROBING USB &amp; WIRELESS SUBSYSTEMS…</p>
      </Card>
    );
  }

  return (
    <>
      <ProcessBanner
        moduleTag="HARDWARE & FLEET DISCOVERY"
        title="USB + Wireless Onboarding, Owner Attestation & Fleet Sweep"
        summary="Enumerates physical USB descriptors, host PnP bridges, Wi-Fi interfaces, and Web Bluetooth/BLE GATT links, binds hardware to uploaded firmware images, and sweeps the entire fleet for zero-day and known CVEs."
        engines={['WebUSB + BLE', 'Chipset ID', 'Attestation Gate', 'Fleet Zero-Day']}
        steps={[
          { label: 'Bus Discovery', detail: 'Reads WebUSB descriptors, host USB trees, and WLAN/BLE radios concurrently.' },
          { label: 'Scope Attestation', detail: 'Mints an org-isolated attestation token granting authorized test & fuzz access.' },
          { label: 'Chipset Heuristic', detail: 'Flags ADB ports, Qualcomm EDL, SWD/JTAG probes, and UART serial exposed bridges.' },
          { label: 'Sweep & Verify', detail: 'Hunts N-day SBOM + zero-day flaws across devices and verifies CVEs live online.' },
        ]}
      />
      <Card>
        {err && <p role="alert" style={{ color: '#f87171', fontSize: 13, margin: '0 0 10px' }}>{err}</p>}
        {done && <p role="status" style={{ color: '#6ee7b7', fontSize: 13, margin: '0 0 10px' }}>{done}</p>}

        <MultiPageWorkspace
          label="Hardware & fleet discovery workspace pages"
          pages={[
            {
              id: 'buses',
              label: 'Live Buses (USB / Wireless)',
              category: 'Discovery',
              tone: 'cyan',
              badge: usbDevices.length + wirelessDevices.length,
              summary: 'Real-time WebUSB, Web Bluetooth/BLE, and host PnP/WLAN enumeration + 1-click attestation.',
              kpis: [
                { label: 'USB', value: usbDevices.length, tone: 'cyan' },
                { label: 'Wireless', value: wirelessDevices.length, tone: 'violet' },
              ],
              render: () => (
                <div>
                  <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                    <Badge tone={device ? 'green' : 'gray'}>{device ? `${device.transport.toUpperCase()} SELECTED` : 'READY TO PAIR'}</Badge>
                    {supported ? (
                      <button className="sf-btn sf-btn-accent" onClick={connect}>
                        Connect USB Device
                      </button>
                    ) : (
                      <Badge tone="amber">WebUSB requires HTTPS / localhost Chrome</Badge>
                    )}
                    {btSupported && (
                      <button className="sf-btn" style={{ borderColor: 'rgba(168,85,247,0.45)', color: '#e9d5ff' }} onClick={connectBluetooth}>
                        Pair Wireless BLE
                      </button>
                    )}
                    {signedIn && (
                      <button className="sf-btn" style={{ marginLeft: 'auto', fontSize: 12 }} onClick={() => void loadNative()}>
                        ⟳ Refresh Live Buses
                      </button>
                    )}
                  </div>

                  {/* Bus Filter & Hardware Chipset Filter Strip */}
                  {signedIn && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginTop: 12 }}>
                      {(['all', 'usb', 'wireless'] as const).map((f) => (
                        <button
                          key={f}
                          type="button"
                          className={busFilter === f ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                          style={{ padding: '4px 11px', fontSize: 11.5 }}
                          onClick={() => setBusFilter(f)}
                        >
                          {f === 'all' ? 'All Transports' : f === 'usb' ? 'USB & Wired' : 'Wireless (Wi-Fi / BLE)'}
                        </button>
                      ))}
                      <input
                        className="sf-input"
                        placeholder="Filter by name, VID:PID, SSID, chipset…"
                        value={searchQ}
                        onChange={(e) => setSearchQ(e.target.value)}
                        style={{ flex: '1 1 220px', fontSize: 12.5, padding: '6px 10px' }}
                      />
                    </div>
                  )}

                  {/* Host Live Discovery Split: USB Hardware vs Wireless Radios */}
                  {signedIn === true && (
                    <div className="sf-hw-split">
                      <div className="sf-hw-panel sf-hw-panel--usb">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
                          <span className="sf-signal-dot" />
                          <span style={{ fontSize: 11.5, fontWeight: 700, letterSpacing: 1.8, color: '#67e8f9' }}>
                            CONNECTED VIA USB ({usbDevices.length})
                          </span>
                          {nativeSrc && <Badge tone="cyan">{nativeSrc}</Badge>}
                        </div>
                        {usbDevices.length === 0 ? (
                          <Empty title="No USB bus devices reported" hint="Plug in USB hardware or use WebUSB Connect above." />
                        ) : (
                          <div style={{ display: 'grid', gap: 8, maxHeight: 260, overflowY: 'auto', paddingRight: 2 }}>
                            {usbDevices.map((d) => {
                              const selected = device?.instanceId === d.id;
                              return (
                                <div key={d.id} className={`sf-hw-card${selected ? ' selected' : ''}`}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                    <span className={`sf-signal-dot${d.status === 'OK' ? '' : ' sf-signal-dot--amber'}`} />
                                    <b style={{ color: '#f8fafc', fontSize: 13 }}>{d.name}</b>
                                    <Badge tone="cyan">USB</Badge>
                                    {identifyChipset(d.name, d.vid) && <Badge tone="amber">{identifyChipset(d.name, d.vid)}</Badge>}
                                    {d.vid && d.pid && <Code>{hex(d.vid)}:{hex(d.pid)}</Code>}
                                    <button className="sf-btn" style={{ marginLeft: 'auto', padding: '3px 10px', fontSize: 11.5 }} onClick={() => attachNative(d)}>
                                      {selected ? 'Selected ✓' : 'Select →'}
                                    </button>
                                  </div>
                                  <div style={{ fontSize: 11.5, color: '#94a3b8', display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                                    {d.manufacturer && <span>{d.manufacturer}</span>}
                                    {d.serial && <span>S/N: {d.serial.slice(0, 26)}</span>}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>

                      <div className="sf-hw-panel sf-hw-panel--wireless">
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 10 }}>
                          <span className="sf-signal-dot" style={{ background: '#c084fc', boxShadow: '0 0 10px #c084fc' }} />
                          <span style={{ fontSize: 11.5, fontWeight: 700, letterSpacing: 1.8, color: '#e9d5ff' }}>
                            CONNECTED VIA WIRELESS ({wirelessDevices.length})
                          </span>
                          <Badge tone="violet">WI-FI · BLE</Badge>
                        </div>
                        {wirelessDevices.length === 0 ? (
                          <Empty title="No active Wi-Fi or Bluetooth peers reported" hint="Pair Bluetooth/BLE or Wi-Fi hardware, or register manually on Page 03." />
                        ) : (
                          <div style={{ display: 'grid', gap: 8, maxHeight: 260, overflowY: 'auto', paddingRight: 2 }}>
                            {wirelessDevices.map((d) => {
                              const selected = device?.instanceId === d.id;
                              const tr = (d.transport ?? 'wifi').toUpperCase();
                              return (
                                <div key={d.id} className={`sf-hw-card${selected ? ' selected' : ''}`}>
                                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                    <span className="sf-signal-dot" style={{ background: '#c084fc', boxShadow: '0 0 10px #c084fc' }} />
                                    <b style={{ color: '#f8fafc', fontSize: 13 }}>{d.name}</b>
                                    <Badge tone="violet">{tr}</Badge>
                                    {d.signal && <Badge tone="green">{d.signal}</Badge>}
                                    <button className="sf-btn" style={{ marginLeft: 'auto', padding: '3px 10px', fontSize: 11.5 }} onClick={() => attachNative(d)}>
                                      {selected ? 'Selected ✓' : 'Select →'}
                                    </button>
                                  </div>
                                  <div style={{ fontSize: 11.5, color: '#94a3b8', display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                                    {d.manufacturer && <span>{d.manufacturer}</span>}
                                    {d.serial && <span>Addr: {d.serial.slice(0, 26)}</span>}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        )}
                      </div>
                    </div>
                  )}

                  {nativeNote && <p style={{ color: '#94a3b8', fontSize: 12, marginTop: 8 }}>{nativeNote}</p>}

                  {device ? (
                    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 16, marginTop: 14, fontSize: 13.5 }}>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <span style={{ fontSize: 11.5, letterSpacing: 2, color: '#67e8f9', fontWeight: 700 }}>
                          {device.source === 'native' ? 'HOST HARDWARE SELECTED' : device.source === 'bluetooth' ? 'WEB BLUETOOTH SELECTED' : 'WEBUSB DESCRIPTOR SELECTED'}
                        </span>
                        <Badge tone={device.transport === 'usb' ? 'cyan' : 'violet'}>{device.transport.toUpperCase()}</Badge>
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 8, marginTop: 8 }}>
                        <div>Product: <b style={{ color: '#fff' }}>{device.productName ?? 'unknown'}</b></div>
                        <div>Maker: <b style={{ color: '#fff' }}>{device.manufacturerName ?? 'unknown'}</b></div>
                        {(device.vendorId > 0 || device.productId > 0) && (
                          <div>VID:PID <Code>{hex4(device.vendorId)}:{hex4(device.productId)}</Code></div>
                        )}
                        {device.signal && <div>Signal: <b style={{ color: '#6ee7b7' }}>{device.signal}</b></div>}
                        {device.serialNumber && <div>ID/Serial: <Code>{device.serialNumber.slice(0, 32)}</Code></div>}
                      </div>
                      <div style={{ display: 'flex', gap: 8, marginTop: 14, flexWrap: 'wrap', alignItems: 'center' }}>
                        {signedIn === false ? (
                          <a className="sf-btn sf-btn-accent" href="/login">Sign in to register</a>
                        ) : (
                          <span style={{ fontSize: 11.5, letterSpacing: 1.5, color: signedIn ? '#6ee7b7' : '#64748b' }}>
                            {signedIn ? '● ATTESTABLE' : '○ CHECKING…'}
                          </span>
                        )}
                        <input className="sf-input" placeholder="device name (e.g. gateway-wlan0)" value={name} onChange={(e) => setName(e.target.value)} style={{ flex: '1 1 180px' }} />
                        <input className="sf-input" placeholder="legal basis — ownership / ticket ref" value={basis} onChange={(e) => setBasis(e.target.value)} style={{ flex: '2 1 260px' }} />
                        <button className="sf-btn sf-btn-accent" onClick={register} disabled={busy}>{busy ? 'Attesting…' : 'Register + Attest'}</button>
                      </div>
                    </div>
                  ) : (
                    <div style={{ marginTop: 14 }}>
                      <Empty
                        title="Select a USB or Wireless device above to attest"
                        hint="Detected USB and Wireless hardware can be attested in one click and launched directly inside Device Lab."
                      />
                    </div>
                  )}
                </div>
              ),
            },
            {
              id: 'fleet',
              label: 'Registered Fleet & Zero-Day',
              category: 'Inventory',
              tone: 'violet',
              badge: registered?.length ?? 0,
              summary: 'Attested hardware roster, 1-click Zero-Day Hunter, Fleet Sweep, and deep-links to Lab/Emulator/Reports.',
              kpis: [
                { label: 'USB/Wired', value: regUsb.length, tone: 'cyan' },
                { label: 'Wireless', value: regWireless.length, tone: 'violet' },
              ],
              render: () =>
                signedIn && registered && registered.length > 0 ? (
                  <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 16, fontSize: 13 }}>
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 8, marginBottom: 10 }}>
                      <span style={{ fontSize: 12, letterSpacing: 2, color: '#e2e8f0', fontWeight: 700 }}>
                        REGISTERED HARDWARE FLEET ({registered.length})
                      </span>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                        <Badge tone="cyan">USB / Wired: {regUsb.length}</Badge>
                        <Badge tone="violet">Wireless: {regWireless.length}</Badge>
                        <button
                          type="button"
                          className="sf-btn"
                          disabled={sweeping || registered.length === 0}
                          style={{ padding: '4px 10px', fontSize: 11, borderColor: 'rgba(244,63,94,0.4)', color: '#fda4af' }}
                          onClick={() => void sweepFleetZeroDays()}
                        >
                          {sweeping ? 'Sweeping Fleet…' : '⚡ Sweep Fleet'}
                        </button>
                      </div>
                    </div>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 10 }}>
                      {shownRegistered.map((d) => {
                        const isWireless = WIRELESS_TRANSPORTS.has(d.transport);
                        const fw = firmwareMap[d.id];
                        const hunt = huntResults[d.id];
                        const fleet = fleetMap[d.id];
                        const chip = identifyChipset(d.name, d.fingerprint);
                        return (
                          <div key={d.id} className="sf-hw-card">
                            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                              <span className="sf-signal-dot" style={isWireless ? { background: '#c084fc', boxShadow: '0 0 10px #c084fc' } : undefined} />
                              <b style={{ color: '#fff' }}>{d.name}</b>
                              <Badge tone={isWireless ? 'violet' : 'cyan'}>{d.transport.toUpperCase()}</Badge>
                              {chip && <Badge tone="amber">{chip}</Badge>}
                              {fw && <Badge tone="green">FW v{fw.version}</Badge>}
                              {fleet && <Badge tone={fleet.attackSurfaceScore >= 70 ? 'rose' : 'gray'}>Surface {fleet.attackSurfaceScore}/100</Badge>}
                            </div>
                            <div style={{ display: 'flex', gap: 6, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', fontSize: 11.5, color: '#64748b' }}>
                              <span>{d.fingerprint ? <Code>{String(d.fingerprint).slice(0, 28)}</Code> : d.created_at ? fmtUtcDate(d.created_at) : ''}</span>
                              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginLeft: 'auto' }}>
                                <button
                                  type="button"
                                  className="sf-btn"
                                  disabled={busy}
                                  style={{ padding: '4px 9px', fontSize: 11 }}
                                  title="Mint or refresh an authorization attestation id scoped to this device"
                                  onClick={() => void mintAttestationFor(d)}
                                >
                                  Attest
                                </button>
                                <button
                                  type="button"
                                  className="sf-btn"
                                  disabled={huntingId === d.id}
                                  style={{ padding: '4px 9px', fontSize: 11, borderColor: 'rgba(244,63,94,0.45)', color: '#fda4af' }}
                                  onClick={() => void runQuickZeroDayHunt(d)}
                                >
                                  {huntingId === d.id ? 'Hunting…' : '⚡ Zero-Day'}
                                </button>
                                <a href={`/lab?deviceId=${encodeURIComponent(d.id)}`} className="sf-btn sf-btn-accent" style={{ padding: '4px 9px', fontSize: 11 }}>
                                  Lab →
                                </a>
                                <a href={`/emulator?deviceId=${encodeURIComponent(d.id)}`} className="sf-btn" style={{ padding: '4px 9px', fontSize: 11 }}>
                                  Emulator →
                                </a>
                                <a href={`/attacks?deviceId=${encodeURIComponent(d.id)}`} className="sf-btn" style={{ padding: '4px 9px', fontSize: 11 }}>
                                  Attack Sim →
                                </a>
                                <a href={`/reports?deviceId=${encodeURIComponent(d.id)}`} className="sf-btn" style={{ padding: '4px 9px', fontSize: 11 }}>
                                  Report →
                                </a>
                              </div>
                            </div>
                            {hunt && (
                              <div style={{ marginTop: 4, padding: '7px 9px', borderRadius: 8, background: 'rgba(2,6,23,0.65)', border: '1px solid rgba(244,63,94,0.28)', fontSize: 11.5 }}>
                                <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginBottom: 4 }}>
                                  <Badge tone={hunt.candidates.length > 0 ? 'rose' : 'green'}>
                                    {hunt.candidates.length} Zero-Day Hit(s)
                                  </Badge>
                                  <span style={{ color: '#cbd5e1' }}>Risk {hunt.riskScore}/100</span>
                                  {hunt.confirmedCves && hunt.confirmedCves.slice(0, 2).map((c) => (
                                    <Badge key={c.cveId} tone="cyan">{c.cveId}</Badge>
                                  ))}
                                  {hunt.taintPaths && hunt.taintPaths.length > 0 && (
                                    <Badge tone={hunt.taintPaths.some((t) => !t.sanitized) ? 'rose' : 'cyan'}>
                                      {hunt.taintPaths.filter((t) => !t.sanitized).length} Unsanitized Taint
                                    </Badge>
                                  )}
                                  {hunt.binaryMatrix && (
                                    <Badge tone={hunt.binaryMatrix.suspiciousPacking ? 'amber' : 'gray'}>
                                      H={hunt.binaryMatrix.overallEntropy}
                                    </Badge>
                                  )}
                                  <button
                                    type="button"
                                    className="sf-btn"
                                    style={{ marginLeft: 'auto', padding: '2px 8px', fontSize: 10.5 }}
                                    onClick={() => {
                                      const blob = new Blob([JSON.stringify(hunt, null, 2)], { type: 'application/json' });
                                      const url = URL.createObjectURL(blob);
                                      const a = document.createElement('a');
                                      a.href = url;
                                      a.download = `zeroday-${d.name.replace(/[^a-zA-Z0-9_-]/g, '_')}.json`;
                                      a.click();
                                      window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                                    }}
                                  >
                                    Export JSON
                                  </button>
                                </div>
                                {hunt.candidates.slice(0, 3).map((c) => (
                                  <div key={c.id} style={{ color: '#e2e8f0', marginTop: 2 }}>
                                    · {c.findingId ? <a href={`/findings/${c.findingId}`} style={{ color: '#67e8f9' }}>{c.title}</a> : c.title}{' '}
                                    <span style={{ color: '#fda4af' }}>(CVSS {c.cvssV4})</span>
                                  </div>
                                ))}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                ) : (
                  <Empty
                    title={signedIn ? 'No registered devices yet' : 'Sign in to inspect your device fleet'}
                    hint="Pair USB/wireless hardware on Page 01 or register off-bus hardware on Page 03 to populate your fleet."
                  />
                ),
            },
            {
              id: 'manual',
              label: 'Off-Bus & Debug Registration',
              category: 'Provisioning',
              tone: 'amber',
              summary: 'Register Wi-Fi, BLE, Zigbee, Z-Wave, UART, or JTAG/SWD probes directly with ownership attestation.',
              render: () => (
                <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 16, fontSize: 13.5 }}>
                  <div style={{ fontSize: 12, letterSpacing: 2, color: '#94a3b8' }}>MANUAL REGISTRATION — WIRELESS (WIFI/BLE/ZIGBEE) &amp; DEBUG PROBES</div>
                  <p style={{ fontSize: 12.5, color: '#94a3b8', margin: '6px 0 12px' }}>
                    Attach non-enumerated hardware targets and mint a scoped attestation token directly.
                  </p>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                    <select className="sf-input" value={mTransport} onChange={(e) => setMTransport(e.target.value)} style={{ flex: '0 1 130px' }}>
                      {TRANSPORTS.map((t) => (<option key={t} value={t}>{t}</option>))}
                    </select>
                    <input className="sf-input" placeholder="device name (e.g. smart-cam-wifi)" value={mName} onChange={(e) => setMName(e.target.value)} style={{ flex: '1 1 180px' }} />
                    <input className="sf-input" placeholder="fingerprint — MAC / VID:PID / BSSID (optional)" value={mFp} onChange={(e) => setMFp(e.target.value)} style={{ flex: '1 1 240px' }} />
                    <input className="sf-input" placeholder="legal basis — ownership / ticket ref" value={mBasis} onChange={(e) => setMBasis(e.target.value)} style={{ flex: '2 1 260px' }} />
                    <button className="sf-btn sf-btn-accent" onClick={registerManual} disabled={busy}>{busy ? 'Registering…' : 'Register'}</button>
                  </div>
                  {!manual && (
                    <button className="sf-btn" style={{ marginTop: 10, fontSize: 11.5 }} onClick={() => { setManual(true); setErr(''); }}>
                      Off-bus / manual registration (Wi-Fi / BLE / Zigbee / UART / JTAG) →
                    </button>
                  )}
                </div>
              ),
            },
            {
              id: 'cve',
              label: 'CVE Lookup & Device CLI',
              category: 'Verification',
              tone: 'rose',
              badge: Object.values(huntResults).flatMap((h) => h.confirmedCves ?? []).length || undefined,
              summary: 'Online NVD/CIRCL CVE validation for fleet hits plus manual curl commands for device attestation.',
              render: () => (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <CveVerifyPanel
                    suggestedCves={Object.values(huntResults).flatMap((h) => h.confirmedCves ?? []).slice(0, 6)}
                    title="CHECK DEVICE CVE / ZERO-DAY FINDINGS ON THE INTERNET"
                  />
                  <ManualCommandPanel compact moduleKey="devices" />
                </div>
              ),
            },
          ]}
        />
      </Card>
    </>
  );
}
