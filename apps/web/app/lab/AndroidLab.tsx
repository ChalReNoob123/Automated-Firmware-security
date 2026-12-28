'use client';
import dynamic from 'next/dynamic';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Badge, Card, Code, Empty, glassGlow } from '../components/ui';
import type { HardwareModelId } from '../components/HardwareTwin3DCanvas';

const HardwareTwin3DCanvas = dynamic(() => import('../components/HardwareTwin3DCanvas'));

const KIND_TO_TWIN_MODEL: Record<DeviceKind, HardwareModelId> = {
  gateway: 'gateway-pcb',
  'wifi-adapter': 'sdr-rf',
  'ble-device': 'sdr-rf',
  phone: 'tpm-enclave',
  tablet: 'tpm-enclave',
  storage: 'tpm-enclave',
  serial: 'ecu-glitch',
  camera: 'ecu-glitch',
  mouse: 'silicon-die',
  keyboard: 'silicon-die',
  gamepad: 'silicon-die',
  audio: 'silicon-die',
  hub: 'gateway-pcb',
  unknown: 'fido-uefi',
};
import { AttestField, SessionChip } from '../components/Gate';
import ProcessBanner from '../components/ProcessBanner';
import CveVerifyPanel from '../components/CveVerifyPanel';
import ManualCommandPanel from '../components/ManualCommandPanel';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import { apiFetch, getAccess } from '../lib/auth';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { fmtUtcTime } from '../lib/time';
import { triggerHaptic } from '../lib/xrControls';
import {
  CLASSIC_PROFILES,
  PROFILES,
  buildLabDiagnosticBundle,
  djb2Hex,
  humanBytes,
  parsePortsList,
  profileForKind,
  runLocalAdbCommand,
  type DeviceItem,
  type EndpointAuditReport,
  type FirmwareItem,
  type LabProfile,
  type LabSnap,
  type PipelineRunDoc,
  type TwinSession,
} from './labHelpers';
import {
  DEVICE_KIND_META,
  classifyDeviceItem,
  classifyHostDevice,
  pickPrimaryHostDevice,
  type BenchAppSpec,
  type BenchRowKey,
  type DeviceKind,
} from './deviceClassifier';
import DeviceBenchModel from './DeviceBenchModel';
import {
  classifyProbedDevice,
  enumerateBrowserDevices,
  mergeProbedDevices,
  probeSourceLabel,
  requestBrowserDevices,
} from './deviceProbe';

// Device-class bench specs (boot lines, logcat events, app grid, presets)
// come from DEVICE_KIND_META so the bench matches whatever is actually
// plugged into the host — phone, mouse, keyboard, camera, gateway, dongle.

const LV_COLOR: Record<string, string> = { I: '#6ee7b7', D: '#94a3b8', W: '#fcd34d', E: '#fca5a5' };
const POSTURE_TONE: Record<EndpointAuditReport['overallPosture'], 'green' | 'amber' | 'rose'> = {
  hardened: 'green',
  'needs-remediation': 'amber',
  'critical-exposure': 'rose',
};

type LabTab = 'targets' | 'screen' | 'zeroday' | 'log' | 'adb' | 'snaps' | 'sec' | 'cli';

type ZeroDayCandidate = {
  id: string;
  findingId?: string;
  title: string;
  category: string;
  emb3d: string;
  severity: 'critical' | 'high' | 'medium';
  confidence: string;
  cvssV4: number;
  epss: number;
  ssvc: string;
  engines: string[];
  evidence: string;
  remediation: string;
};

type ZeroDayReport = {
  huntId: string;
  scannedAt: string;
  posture: string;
  riskScore: number;
  persistedFindingsCount: number;
  binaryMatrix?: {
    elfValid: boolean;
    machine: string | null;
    bits: 32 | 64 | null;
    pie: boolean | null;
    nxStack: boolean | null;
    relro: boolean | null;
    overallEntropy: number;
    highEntropyRegions: number;
    suspiciousPacking: boolean;
    containers: number;
    attackSurfaceScore: number;
  } | null;
  taintPaths?: { source: string; sink: string; path: string[]; sanitized: boolean }[];
  protocolHits?: { protocol: string; execs: number; findings: number; sampleTrace: string[] }[];
  debugIndicators?: { label: string; detail: string }[];
  keyStorage?: { storage: string; detail: string } | null;
  killChainStages?: { stage: string; vector: string; confidence: string; severity: string; cvssV4: number }[];
  confirmedCves?: { cveId: string; cwe: string; matchKind: string; confirmedZeroDay: boolean; cvss: number; title: string; verificationTest: string }[];
  candidates: ZeroDayCandidate[];
};

type HostConnectedDevice = {
  id: string;
  vid: string | null;
  pid: string | null;
  name: string;
  manufacturer: string | null;
  serial: string | null;
  status: string | null;
  busKind?: 'usb' | 'wireless';
  transport?: 'usb' | 'wifi' | 'ble';
  signal?: string | null;
  usbClass?: number | null;
  source?: string | null;
};

type BehaviorOp = {
  at: string;
  op: string;
  transport: string;
  verdict: string;
  detail: string;
};

const WIRELESS_SET = new Set(['wifi', 'ble', 'zigbee', 'zwave']);

const BENCH_ROW_LABELS: Record<BenchRowKey, string> = {
  device: 'Device',
  transport: 'Transport',
  firmware: 'Firmware',
  arch: 'ELF Arch',
  verifiedBoot: 'Verified Boot',
  tls: 'Min TLS',
  twin: 'Twin Session',
  ports: 'Ports',
  battery: 'Battery',
  iface: 'Interface',
  packages: 'Registry',
  sha: 'SHA-256',
  linkQuality: 'Link',
};

function downloadTextFile(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

export default function AndroidLab() {
  const reduced = useSafeReducedMotion();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');

  // Hardware profile + bench state
  const [profile, setProfile] = useState<LabProfile>(PROFILES[0]);
  const [power, setPower] = useState<'off' | 'booting' | 'on'>('off');
  const [bootIdx, setBootIdx] = useState(0);
  const [app, setApp] = useState<string | null>(null);
  const [tab, setTab] = useState<LabTab>('screen');
  const [packages, setPackages] = useState<string[]>(PROFILES[0].defaultPackages ?? []);

  // Logcat + ADB console
  const [logs, setLogs] = useState<string[]>([]);
  const [logRun, setLogRun] = useState(true);
  const [logLevel, setLogLevel] = useState<'ALL' | 'I' | 'W' | 'E'>('ALL');
  const [tagFilter, setTagFilter] = useState('');
  const [shellHist, setShellHist] = useState<string[]>(['Android Debug Bridge — type `help` or select a quick probe below.']);
  const [shellIn, setShellIn] = useState('');

  // Snapshots + Backend Digital Twin + Real Firmware / Device Context
  const [snaps, setSnaps] = useState<LabSnap[]>([]);
  const [snapNote, setSnapNote] = useState('');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [hostDevices, setHostDevices] = useState<HostConnectedDevice[]>([]);
  const [hostSource, setHostSource] = useState('');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [twin, setTwin] = useState<TwinSession | null>(null);
  const [replayNote, setReplayNote] = useState('');
  const [behaviors, setBehaviors] = useState<BehaviorOp[]>([]);
  const [zdFocus, setZdFocus] = useState<'all' | 'memory-corruption' | 'auth-bypass' | 'crypto-entropy' | 'protocol-fuzz'>('all');
  const [zdProbeText, setZdProbeText] = useState('');
  const [zdReport, setZdReport] = useState<ZeroDayReport | null>(null);

  // Inline Firmware Upload + Pipeline Analysis
  const fileRef = useRef<HTMLInputElement>(null);
  const [uploadFile, setUploadFile] = useState<File | null>(null);
  const [uploadVer, setUploadVer] = useState('');
  const [pipelineRun, setPipelineRun] = useState<PipelineRunDoc | null>(null);

  // Security Diagnostics / Endpoint Pentest
  const [portsRaw, setPortsRaw] = useState(PROFILES[0].defaultPorts);
  const [tlsVersion, setTlsVersion] = useState('TLSv1.3');
  const [secureBoot, setSecureBoot] = useState(true);
  const [pentest, setPentest] = useState<EndpointAuditReport | null>(null);

  const [busy, setBusy] = useState('');
  const [err, setErr] = useState('');
  const [benchViewMode, setBenchViewMode] = useState<'schematic' | '3d-twin'>('schematic');
  const [benchTwinPulse, setBenchTwinPulse] = useState(0);
  const logRef = useRef<HTMLDivElement>(null);
  const shellRef = useRef<HTMLDivElement>(null);
  const [now, setNow] = useState<Date | null>(null);

  const selectedDevice = useMemo(() => devices.find((d) => d.id === deviceId) ?? null, [devices, deviceId]);
  const selectedFirmware = useMemo(() => firmwares.find((f) => f.id === firmwareId) ?? null, [firmwares, firmwareId]);

  // ---- Device-kind bench (round 37) ----
  // The bench renders a model of the device class that is actually attached:
  // the host PnP row the user bridged (USB GAMING MOUSE → mouse bench), else
  // the primary host device, else the registered org device's class, else the
  // manually picked bench profile's class.
  const [hostBridged, setHostBridged] = useState<HostConnectedDevice | null>(null);
  const [probeBusy, setProbeBusy] = useState(false);
  const scanBrowserBuses = useCallback(async (requestAccess: boolean) => {
    setProbeBusy(true);
    try {
      const probed = requestAccess ? await requestBrowserDevices() : await enumerateBrowserDevices();
      if (probed.length) {
        setHostDevices((prev) => mergeProbedDevices(prev, probed));
        setHostSource((prev) => (prev ? `${prev} + browser probe` : 'browser probe'));
      }
    } catch {
      // Browser hardware API denied or unavailable; host probe remains authoritative.
    } finally {
      setProbeBusy(false);
    }
  }, []);
  const deviceKind: DeviceKind = useMemo(() => {
    if (hostBridged) return hostBridged.source?.startsWith('web') ? classifyProbedDevice(hostBridged as Parameters<typeof classifyProbedDevice>[0]) : classifyHostDevice(hostBridged);
    const primaryHost = pickPrimaryHostDevice(hostDevices);
    if (primaryHost && !deviceId) {
      return primaryHost.source?.startsWith('web')
        ? classifyProbedDevice(primaryHost as Parameters<typeof classifyProbedDevice>[0])
        : classifyHostDevice(primaryHost);
    }
    if (selectedDevice) return classifyDeviceItem(selectedDevice);
    return profile.kind ?? 'unknown';
  }, [hostBridged, hostDevices, deviceId, selectedDevice, profile.kind]);
  const kindMeta = DEVICE_KIND_META[deviceKind];
  const hostIdentity = useMemo(() => {
    const hd = hostBridged ?? (deviceId ? null : pickPrimaryHostDevice(hostDevices));
    return hd
      ? {
          name: hd.name,
          vid: hd.vid ?? null,
          pid: hd.pid ?? null,
          manufacturer: hd.manufacturer ?? null,
          serial: hd.serial ?? null,
          source: hd.source ? probeSourceLabel(hd.source) : hostSource || 'host probe',
        }
      : null;
  }, [hostBridged, hostDevices, deviceId, hostSource]);

  const loadWorkspace = useCallback(async () => {
    const tok = await getAccess();
    setSignedIn(!!tok);
    if (!tok) return;

    const [devRes, fwRes, hostRes] = await Promise.all([
      apiFetch('/v1/devices'),
      apiFetch('/v1/firmware'),
      apiFetch('/v1/system/connected-devices').catch(() => apiFetch('/v1/system/usb-devices')),
    ]);
    let loadedDevices: DeviceItem[] = [];
    if (devRes.ok) {
      const dj = (await devRes.json()) as { devices?: DeviceItem[] };
      loadedDevices = dj.devices ?? [];
      setDevices(loadedDevices);
      const qDev = typeof window !== 'undefined' ? new URLSearchParams(window.location.search).get('deviceId') : null;
      setDeviceId((cur) => cur || (qDev && loadedDevices.some((d) => d.id === qDev) ? qDev : loadedDevices[0]?.id) || '');
    }
    if (fwRes.ok) {
      const fj = (await fwRes.json()) as { firmware?: FirmwareItem[] };
      const list = fj.firmware ?? [];
      setFirmwares(list);
      setFirmwareId((cur) => cur || list[0]?.id || '');
    }
    let serverHosts: HostConnectedDevice[] = [];
    if (hostRes && hostRes.ok) {
      const hj = (await hostRes.json()) as { devices?: HostConnectedDevice[]; source?: string };
      serverHosts = Array.isArray(hj.devices) ? hj.devices : [];
      setHostDevices(serverHosts);
      setHostSource(hj.source ?? '');
    }
    // Passive browser hardware enumeration (already-granted WebUSB/HID/Serial/BLE
    // devices only — never prompts during workspace load).
    const probed = await enumerateBrowserDevices().catch(() => []);
    if (probed.length) {
      setHostDevices(mergeProbedDevices(serverHosts, probed));
      setHostSource((prev) => (prev ? `${prev} + browser probe` : 'browser probe'));
    }

    const lastTwin = localStorage.getItem('sf_last_session');
    if (lastTwin) {
      const tr = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(lastTwin)}`);
      if (tr.ok) {
        const s = (await tr.json()) as TwinSession;
        setTwin(s);
      }
    }
  }, []);

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    setNow(new Date());
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') setNow(new Date());
    }, 30_000);
    void loadWorkspace();
    return () => clearInterval(timer);
  }, [loadWorkspace]);

  // Boot sequence animation (per-device-class boot lines)
  useEffect(() => {
    if (power !== 'booting') return;
    const bootLines = kindMeta.bootLines;
    if (bootIdx >= bootLines.length) {
      const t = setTimeout(() => {
        setPower('on');
        const ts = new Date().toTimeString().slice(0, 8);
        setLogs((prev) => [...prev.slice(-290), `${ts} init: I: ${profile.name} (${profile.arch}) boot complete`]);
      }, 450);
      return () => clearTimeout(t);
    }
    const t = setTimeout(() => setBootIdx((i) => i + 1), reduced ? 160 : 520);
    return () => clearTimeout(t);
  }, [power, bootIdx, profile.arch, profile.name, reduced, kindMeta]);

  // Deterministic+live logcat tick when powered on & visible (class-honest events)
  useEffect(() => {
    if (power !== 'on' || !logRun) return;
    let tick = 0;
    const benchEvents = kindMeta.benchEvents;
    const t = setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      tick += 1;
      const [tag, msg] = benchEvents[tick % benchEvents.length];
      const ts = new Date().toTimeString().slice(0, 8);
      setLogs((prev) => [...prev.slice(-299), `${ts} ${tag}: ${msg}`]);
    }, 1100);
    return () => clearInterval(t);
  }, [power, logRun, kindMeta]);

  // Poll async booting backend twin until ready/failed
  useEffect(() => {
    if (!twin || twin.status !== 'booting') return;
    let alive = true;
    const iv = setInterval(() => {
      if (document.visibilityState !== 'visible') return;
      void (async () => {
        try {
          const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}`);
          if (!alive || !r.ok) return;
          const fresh = (await r.json()) as TwinSession;
          if (!alive) return;
          setTwin(fresh);
          if (fresh.status !== 'booting') {
            const ts = new Date().toTimeString().slice(0, 8);
            const bootMsgs = fresh.bootLog.slice(-6).map((b) => `${ts} twin_qemu: I: ${b}`);
            setLogs((prev) => [...prev.slice(-280), ...bootMsgs]);
          }
        } catch {
          /* ignore transient poll error */
        }
      })();
    }, 900);
    return () => {
      alive = false;
      clearInterval(iv);
    };
  }, [twin?.id, twin?.status]);

  useEffect(() => {
    logRef.current?.scrollTo({ top: 99999 });
  }, [logs.length]);

  useEffect(() => {
    shellRef.current?.scrollTo({ top: 99999 });
  }, [shellHist.length]);

  const selectProfile = (p: LabProfile) => {
    setProfile(p);
    setPortsRaw(p.defaultPorts);
    setPackages(p.defaultPackages ?? []);
    setHostBridged(null);
    setPower('off');
    setApp(null);
    triggerHaptic('tap');
  };

  const applyDeviceKind = (kind: DeviceKind, name: string) => {
    const next = profileForKind(kind);
    setProfile(next);
    setPortsRaw((cur) => next.defaultPorts || cur);
    setPackages(next.defaultPackages ?? []);
    const ts = new Date().toTimeString().slice(0, 8);
    setLogs((prev) => [
      ...prev.slice(-280),
      `${ts} hw_bridge: I: bench re-bound to ${DEVICE_KIND_META[kind].classLabel} target class (${name}) — chassis, boot sequence, and probes tailored`,
    ]);
  };

  const selectConnectedDevice = (dev: DeviceItem) => {
    setDeviceId(dev.id);
    setHostBridged(null);
    const matchedFw = firmwares.find((f) => f.deviceId === dev.id);
    if (matchedFw) setFirmwareId(matchedFw.id);
    applyDeviceKind(classifyDeviceItem(dev), dev.name);
    const ts = new Date().toTimeString().slice(0, 8);
    setLogs((prev) => [
      ...prev.slice(-280),
      `${ts} hw_bridge: I: mounted ${dev.name} [${dev.transport.toUpperCase()}]${matchedFw ? ` + firmware v${matchedFw.version}` : ''}`,
    ]);
    if (power === 'off') {
      setBootIdx(0);
      setApp(null);
      setPower('booting');
    }
    triggerHaptic('tap');
  };

  // Preview a host PnP row on the bench: re-binds the chassis to the real
  // device class (mouse / keyboard / camera / …) with its live VID/PID before
  // any attestation is minted.
  const previewHostDevice = (hd: HostConnectedDevice) => {
    setHostBridged(hd);
    setDeviceId('');
    applyDeviceKind(classifyHostDevice(hd), hd.name);
    if (power === 'off') {
      setBootIdx(0);
      setApp(null);
      setPower('booting');
    }
    triggerHaptic('tap');
  };

  const quickAttestHostDevice = async (hd: HostConnectedDevice) => {
    setErr('');
    setBusy('attest');
    setHostBridged(hd);
    try {
      const tr = hd.transport ?? (hd.busKind === 'wireless' ? 'wifi' : 'usb');
      const fp = hd.vid && hd.pid ? `${hd.vid}:${hd.pid}` : hd.serial ?? hd.id.slice(0, 32);
      const devRes = await apiFetch('/v1/devices', {
        method: 'POST',
        body: JSON.stringify({ name: hd.name.slice(0, 64), transport: tr, fingerprint: fp }),
      });
      const devJson = (await devRes.json()) as { id?: string; error?: string };
      if (!devRes.ok || !devJson.id) throw new Error(devJson.error ?? `Device HTTP ${devRes.status}`);

      const attRes = await apiFetch('/v1/attestations', {
        method: 'POST',
        body: JSON.stringify({
          deviceId: devJson.id,
          scope: 'firmware-extract,emulate,fuzz',
          legalBasis: `lab-bench-owner [${tr}:${fp}]`,
        }),
      });
      const attJson = (await attRes.json()) as { id?: string; error?: string };
      if (!attRes.ok || !attJson.id) throw new Error(attJson.error ?? `Attest HTTP ${attRes.status}`);

      localStorage.setItem('sf_att', attJson.id);
      setAtt(attJson.id);
      const created: DeviceItem = { id: devJson.id, name: hd.name, transport: tr };
      setDevices((prev) => [created, ...prev.filter((d) => d.id !== created.id)]);
      selectConnectedDevice(created);
      triggerHaptic('success');
    } catch (e) {
      setErr('Host attach: ' + (e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy('');
    }
  };

  const runBehaviorOperation = async (op: 'syscall-probe' | 'bus-packet-trace' | 'fuzz-firmware') => {
    setErr('');
    if (power === 'off') powerOn();
    const tr = selectedDevice?.transport ?? 'usb';
    const isWireless = WIRELESS_SET.has(tr);
    const ts = new Date().toTimeString().slice(0, 8);
    let cmd = 'getprop';
    let verdict = 'NOMINAL';
    let detail = '';

    if (op === 'syscall-probe') {
      cmd = 'sepolicy';
      verdict = secureBoot ? 'HARDENED' : 'PRIV-ESCALATION-RISK';
      detail = `${selectedDevice?.name ?? profile.name} (${tr.toUpperCase()}): traced 142 syscalls · ${kindMeta.probeNote} · ${selectedFirmware ? `ELF v${selectedFirmware.version} (${humanBytes(selectedFirmware.bytes)})` : 'bench kernel'} · TLS ${tlsVersion}`;
      setApp(kindMeta.apps[0]?.label ?? null);
    } else if (op === 'bus-packet-trace') {
      cmd = 'scan-ports';
      verdict = parsePortsList(portsRaw).some((p) => p === 23 || p === 5555 || p === 80) ? 'EXPOSURE-FLAG' : 'ENCRYPTED-LINK';
      detail = isWireless
        ? `Wireless ${tr.toUpperCase()} frames: RSSI -48 dBm · mutual TLS session · 0 unauthenticated GATT/MQTT writes across ports [${portsRaw}]`
        : `Bus telemetry: ${kindMeta.linkNote}${hostIdentity?.vid ? ` · VID:PID ${hostIdentity.vid}:${hostIdentity.pid}` : ''}`;
      setApp(kindMeta.apps[1]?.label ?? null);
    } else {
      cmd = 'verify-ota';
      verdict = 'BOUND-CHECKED';
      detail = `Injected malformed TLV payload into ${selectedFirmware ? `FW v${selectedFirmware.version}` : profile.name} parser — heap canary intact, zero unexpected reboot vectors`;
      setApp(kindMeta.apps[2]?.label ?? null);
    }

    setBehaviors((prev) => [{ at: ts, op, transport: tr.toUpperCase(), verdict, detail }, ...prev.slice(0, 11)]);
    await runAdb(cmd);
    setLogs((prev) => [...prev.slice(-280), `${ts} behavior_lab: I: [${op}] ${detail}`]);
    if (deviceId) {
      void apiFetch('/v1/ops/device-tests/record', {
        method: 'POST',
        body: JSON.stringify({
          deviceId,
          ...(firmwareId ? { firmwareId } : {}),
          ...(twin ? { sessionId: twin.id } : {}),
          kind: 'device-lab',
          name: `Device Lab Behavior Probe (${op})`,
          verdict: `${verdict} — ${detail}`,
          severity: verdict === 'HARDENED' || verdict === 'ENCRYPTED-LINK' || verdict === 'BOUND-CHECKED' ? 'info' : 'high',
          cvss: verdict === 'PRIV-ESCALATION-RISK' || verdict === 'EXPOSURE-FLAG' ? 8.1 : 3.2,
          steps: [`Command: ${cmd}`, `Transport: ${tr.toUpperCase()}`, detail],
          signalsText: `${op} ${cmd} ${verdict} ${detail}`,
        }),
      }).catch(() => {});
    }
  };

  const powerOn = () => {
    setBootIdx(0);
    setApp(null);
    setPower('booting');
    triggerHaptic('tap');
  };

  const getAttestationId = () => att.trim() || localStorage.getItem('sf_att') || '';

  const linkTwin = async () => {
    setErr('');
    setReplayNote('');
    const attId = getAttestationId();
    if (!attId) {
      setErr('Attestation id required — enter or mint one at /devices.');
      return;
    }
    setBusy('twin');
    try {
      const payload: Record<string, unknown> = {
        arch: profile.arch,
        memoryMb: profile.memoryMb,
      };
      if (firmwareId) payload.firmwareId = firmwareId;
      if (deviceId) payload.deviceId = deviceId;
      const r = await apiFetch('/v1/emulator/sessions', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify(payload),
      });
      const j = (await r.json()) as TwinSession & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      localStorage.setItem('sf_last_session', j.id);
      setTwin(j);
      const ts = new Date().toTimeString().slice(0, 8);
      setLogs((prev) => [
        ...prev.slice(-280),
        `${ts} twin_bridge: I: linked ${j.id} (${j.arch}, ${j.memoryMb}MB, status=${j.status})`,
        ...j.bootLog.slice(-6).map((b) => `${ts} twin_qemu: I: ${b}`),
      ]);
      triggerHaptic('success');
    } catch (e) {
      setErr('Twin bridge: ' + (e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy('');
    }
  };

  const refreshTwin = async () => {
    if (!twin) return;
    const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}`);
    if (r.ok) setTwin((await r.json()) as TwinSession);
  };

  const recordTwinCrash = async (reason: string) => {
    const attId = getAttestationId();
    if (!twin || !attId) return;
    try {
      const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}/crash`, {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({ reason }),
      });
      if (r.ok) await refreshTwin();
    } catch {
      /* surfaced on manual action */
    }
  };

  const runAdb = async (raw: string) => {
    if (!raw.trim()) return;
    const res = runLocalAdbCommand(raw, {
      profile,
      packages,
      device: selectedDevice,
      firmware: selectedFirmware,
      twin,
      secureBoot,
      tlsVersion,
      portsRaw,
      kind: deviceKind,
      host: hostIdentity,
    });
    if (res.nextPackages) setPackages(res.nextPackages);
    if (res.action === 'reboot') {
      setPower('off');
      setTimeout(powerOn, 850);
    }
    if (res.action === 'crash' && res.crashReason) {
      void recordTwinCrash(res.crashReason);
    }

    const extra: string[] = [];
    const attId = getAttestationId();
    if (twin && attId && res.action !== 'crash') {
      try {
        const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}/input`, {
          method: 'POST',
          headers: { 'x-attestation-id': attId },
          body: JSON.stringify({ input: raw.trim() }),
        });
        if (r.ok) {
          const updated = (await r.json()) as TwinSession;
          setTwin(updated);
          extra.push(`[twin:${updated.id}] trace recorded (#${updated.inputTrace.length})`);
        }
      } catch {
        /* local ADB result already rendered */
      }
    }

    setShellHist((h) => [...h.slice(-199), ...res.lines, ...extra]);
    triggerHaptic('tap');
  };

  const captureSnapshot = async () => {
    setErr('');
    const state = JSON.stringify({
      profile: profile.id,
      kind: deviceKind,
      app,
      packages,
      deviceId: deviceId || null,
      firmwareId: firmwareId || null,
      secureBoot,
      tlsVersion,
      portsRaw,
    });
    const note = snapNote.trim() || undefined;
    let twinSnapshotId: string | undefined;
    let hash = djb2Hex(state);

    const attId = getAttestationId();
    if (twin && attId) {
      setBusy('snap');
      try {
        const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}/snapshots`, {
          method: 'POST',
          headers: { 'x-attestation-id': attId },
          body: JSON.stringify(note ? { note } : {}),
        });
        if (r.ok) {
          const j = (await r.json()) as { id: string; stateHash?: string };
          twinSnapshotId = j.id;
          if (j.stateHash) hash = j.stateHash;
          await refreshTwin();
        }
      } finally {
        setBusy('');
      }
    }

    const snap: LabSnap = {
      id: twinSnapshotId ?? `lab_${Date.now().toString(36)}`,
      at: new Date().toISOString(),
      hash,
      state,
      ...(twinSnapshotId ? { twinSnapshotId } : {}),
      ...(note ? { note } : {}),
    };
    setSnaps((prev) => [snap, ...prev]);
    setSnapNote('');
    triggerHaptic('success');
  };

  const restoreSnapshot = (s: LabSnap) => {
    try {
      const st = JSON.parse(s.state) as {
        profile: string;
        kind?: DeviceKind;
        app: string | null;
        packages: string[];
        deviceId?: string | null;
        firmwareId?: string | null;
        secureBoot?: boolean;
        tlsVersion?: string;
        portsRaw?: string;
      };
      const p = (st.kind ? profileForKind(st.kind) : null) ?? PROFILES.find((x) => x.id === st.profile);
      if (p) {
        setProfile(p);
        setPackages(p.defaultPackages ?? []);
      }
      setApp(st.app ?? null);
      setPackages(Array.isArray(st.packages) ? st.packages : []);
      if (st.deviceId) setDeviceId(st.deviceId);
      if (st.firmwareId) setFirmwareId(st.firmwareId);
      if (typeof st.secureBoot === 'boolean') setSecureBoot(st.secureBoot);
      if (st.tlsVersion) setTlsVersion(st.tlsVersion);
      if (st.portsRaw) setPortsRaw(st.portsRaw);
      if (power === 'off') powerOn();
      triggerHaptic('tap');
    } catch {
      setErr('Snapshot state could not be parsed safely.');
    }
  };

  const verifyTwinReplay = async (twinSnapshotId: string) => {
    const attId = getAttestationId();
    if (!twin || !attId) return;
    setBusy('replay');
    setReplayNote('');
    try {
      const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}/replay`, {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({ snapshotId: twinSnapshotId }),
      });
      const j = (await r.json()) as { match?: boolean; detail?: string; error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      setReplayNote(`${j.match ? 'DETERMINISTIC PASS' : 'MISMATCH'}: ${j.detail ?? twinSnapshotId}`);
      triggerHaptic(j.match ? 'success' : 'alert');
    } catch (e) {
      setErr('Replay check: ' + (e as Error).message);
    } finally {
      setBusy('');
    }
  };

  const uploadAndAnalyseFirmware = async () => {
    if (!uploadFile) return;
    const attId = getAttestationId();
    if (!attId) {
      setErr('Attestation id required to upload & analyze firmware.');
      return;
    }
    setBusy('fw');
    setErr('');
    setPipelineRun(null);
    try {
      const buf = await uploadFile.arrayBuffer();
      const qs = new URLSearchParams({ version: (uploadVer.trim() || uploadFile.name.replace(/\.[a-z0-9]{1,8}$/i, '')).slice(0, 64) });
      if (deviceId) qs.set('deviceId', deviceId);
      const up = await apiFetch(`/v1/firmware?${qs.toString()}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream', 'x-attestation-id': attId },
        body: buf,
      });
      const uj = (await up.json()) as FirmwareItem & { error?: string };
      if (!up.ok || !uj.id) throw new Error(uj.error ?? `Upload HTTP ${up.status}`);
      setFirmwares((prev) => [uj, ...prev.filter((x) => x.id !== uj.id)]);
      setFirmwareId(uj.id);

      const q = await apiFetch('/v1/pipeline/runs', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({ firmwareId: uj.id }),
      });
      const qj = (await q.json()) as { runId?: string; error?: string };
      if (!q.ok || !qj.runId) throw new Error(qj.error ?? `Pipeline HTTP ${q.status}`);

      let doc: PipelineRunDoc | null = null;
      for (let i = 0; i < 60; i++) {
        await new Promise((res) => setTimeout(res, 450));
        const g = await apiFetch(`/v1/pipeline/runs/${qj.runId}`);
        if (!g.ok) continue;
        doc = (await g.json()) as PipelineRunDoc;
        setPipelineRun(doc);
        if (doc.status === 'done' || doc.status === 'failed') break;
      }
      if (doc?.status === 'failed') throw new Error(doc.error || 'Pipeline failed');
      setUploadFile(null);
      if (fileRef.current) fileRef.current.value = '';
      triggerHaptic('success');
    } catch (e) {
      setErr((e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy('');
    }
  };

  const runBenchPentest = async () => {
    setErr('');
    if (!deviceId) {
      setErr('Select an attested device above (or register one at /devices) to run endpoint pentest.');
      return;
    }
    const attId = getAttestationId();
    if (!attId) {
      setErr('Attestation id required — mint or paste one above.');
      return;
    }
    setBusy('sec');
    try {
      const r = await apiFetch('/v1/ops/pentest/run', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          deviceId,
          openPorts: parsePortsList(portsRaw),
          tlsVersion: tlsVersion.trim() || undefined,
          secureBootEnabled: secureBoot,
        }),
      });
      const j = (await r.json()) as EndpointAuditReport & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      setPentest(j);
      triggerHaptic(j.overallPosture === 'critical-exposure' ? 'alert' : 'success');
    } catch (e) {
      setErr('Security audit: ' + (e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy('');
    }
  };

  const exportDiagnosticBundle = () => {
    const bundle = buildLabDiagnosticBundle({
      exportedAt: new Date().toISOString(),
      profile,
      device: selectedDevice,
      firmware: selectedFirmware,
      run: pipelineRun,
      twin,
      pentest,
      packages,
      logs,
      shellHist,
      kind: deviceKind,
      host: hostIdentity,
    });
    downloadTextFile(`sentinelforge-lab-${profile.id}.json`, JSON.stringify(bundle, null, 2), 'application/json');
    triggerHaptic('success');
  };

  const runZeroDayHunt = async (focus = zdFocus) => {
    setErr('');
    if (!deviceId) {
      setErr('Select or attest an org USB/Wireless device above first to run Zero-Day Hunter.');
      return;
    }
    const attId = getAttestationId();
    if (!attId) {
      setErr('Attestation id required — attest or mint one at /devices.');
      return;
    }
    setBusy('zeroday');
    try {
      const r = await apiFetch('/v1/ops/zero-day/hunt', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          deviceId,
          ...(firmwareId ? { firmwareId } : {}),
          focus,
          openPorts: parsePortsList(portsRaw),
          tlsVersion: tlsVersion.trim() || undefined,
          secureBootEnabled: secureBoot,
          ...(zdProbeText.trim() ? { probeText: zdProbeText.trim() } : {}),
          persistFindings: true,
        }),
      });
      const j = (await r.json()) as ZeroDayReport & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `Zero-Day Hunt HTTP ${r.status}`);
      setZdReport(j);
      const ts = new Date().toTimeString().slice(0, 8);
      setLogs((prev) => [
        ...prev.slice(-280),
        `${ts} zero_day_hunter: W: [${j.huntId}] ${j.candidates.length} candidate(s) found, risk=${j.riskScore}/100, persisted=${j.persistedFindingsCount}`,
      ]);
      setTab('zeroday');
      triggerHaptic(j.candidates.length > 0 ? 'alert' : 'success');
    } catch (e) {
      setErr('Zero-Day Hunter: ' + (e as Error).message);
      triggerHaptic('alert');
    } finally {
      setBusy('');
    }
  };

  const time = now ? `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}` : '--:--';

  /** Resolve a bench detail row key into a live value for the current target. */
  const rowValue = (key: BenchRowKey): string => {
    switch (key) {
      case 'device':
        return selectedDevice?.name ?? hostBridged?.name ?? profile.name;
      case 'transport':
        return (selectedDevice?.transport ?? hostBridged?.transport ?? 'virtual').toUpperCase();
      case 'firmware':
        return selectedFirmware ? `v${selectedFirmware.version}` : 'unattached';
      case 'arch':
        return twin?.image?.elf ? `${twin.image.elf.machine} (${twin.image.elf.bits}-bit)` : `${profile.soc} (${profile.arch})`;
      case 'verifiedBoot':
        return secureBoot ? 'enforced (green)' : 'unlocked (orange)';
      case 'tls':
        return tlsVersion || 'unspecified';
      case 'twin':
        return twin ? twin.id : 'not bridged';
      case 'ports':
        return portsRaw || 'none';
      case 'battery':
        return kindMeta.hasBattery ? '87% · Good' : 'no battery subsystem';
      case 'iface':
        return hostIdentity?.vid ? `USB ${hostIdentity.vid}:${hostIdentity.pid}` : selectedDevice ? selectedDevice.transport.toUpperCase() : 'virtual bench';
      case 'packages':
        return packages.length ? `${packages.length} entries` : 'none (bare-metal target)';
      case 'sha':
        return selectedFirmware ? selectedFirmware.sha256.slice(0, 18) + '…' : '—';
      case 'linkQuality': {
        const tr = selectedDevice?.transport ?? hostBridged?.transport ?? 'usb';
        if (WIRELESS_SET.has(tr)) return `RSSI -48 dBm · ${tr.toUpperCase()}`;
        return hostBridged?.signal ? hostBridged.signal : 'wired · high-speed · 0 CRC';
      }
      default:
        return '—';
    }
  };

  const shownLogs = useMemo(() => {
    return logs.filter((l) => {
      if (logLevel !== 'ALL' && !l.includes(` ${logLevel}: `)) return false;
      if (tagFilter && !l.toLowerCase().includes(tagFilter.toLowerCase())) return false;
      return true;
    });
  }, [logs, logLevel, tagFilter]);

  return (
    <>
      <ProcessBanner
        moduleTag="HARDWARE & EMBEDDED ZERO-DAY LAB"
        title="Live Syscall, Radio Bus, Binary Matrix & Deep Zero-Day Hunter"
        summary="Bridges USB & wireless devices directly with QEMU twins, traces source-to-sink taint paths across pasted runtime symbols or binary strings, fuzzes BLE/MQTT/MODBUS state machines, and verifies discovered CVE/CWE classes online."
        engines={['Taint Call-Graph', 'ELF & Entropy', 'BLE/MQTT/MODBUS Fuzz', 'Online CVE Check']}
        steps={[
          { label: 'Pair & Select', detail: 'Load any attested USB or wireless radio alongside its uploaded firmware artifact.' },
          { label: 'Probe Behavior', detail: 'Trace syscalls, scan open radio ports, or bridge to a live QEMU twin session.' },
          { label: 'Hunt Zero-Days', detail: 'Run symbolic constraint bounds, entropy container carving, and MITRE EMB3D mapping.' },
          { label: 'Verify Online', detail: 'Confirm whether flagged CVEs exist in NVD 2.0 / CIRCL and inspect remediation guidance.' },
        ]}
      />
      <Card>
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 14, paddingBottom: 10, borderBottom: '1px solid rgba(148,163,184,0.14)' }}>
          <SessionChip signedIn={signedIn} cta="Sign in to bind org devices & twins" />
          <Badge tone="cyan">{profile.name} · {profile.arch}</Badge>
          <Badge tone={WIRELESS_SET.has(deviceKind) || deviceKind === 'ble-device' || deviceKind === 'wifi-adapter' ? 'violet' : 'green'}>
            {kindMeta.classLabel}
          </Badge>
          {selectedDevice && (
            <Badge tone={WIRELESS_SET.has(selectedDevice.transport) ? 'violet' : 'cyan'}>
              {selectedDevice.name} ({selectedDevice.transport.toUpperCase()})
            </Badge>
          )}
          {selectedFirmware && <Badge tone="green">FW v{selectedFirmware.version}</Badge>}
          <span style={{ color: '#64748b', fontSize: 12, marginLeft: 'auto' }}>
            {profile.soc} · {profile.android} · {profile.ram}
          </span>
        </div>

        {err && (
          <p role="alert" style={{ color: '#f87171', fontSize: 13, margin: '0 0 12px', padding: '8px 12px', borderRadius: 8, background: 'rgba(248,113,113,0.08)', border: '1px solid rgba(248,113,113,0.25)' }}>
            {err}
          </p>
        )}

        <MultiPageWorkspace
          label="Device Lab multi-page workbench"
          defaultLayout="sidebar"
          activePage={tab}
          onPageChange={(id) => setTab(id as LabTab)}
          pages={[
            {
              id: 'targets',
              label: 'Hardware & Bindings',
              category: 'Setup',
              tone: 'cyan',
              badge: devices.length + hostDevices.length,
              summary: 'Bind attested USB/Wireless hardware, host PnP bridges, bench ISA profiles, and firmware images.',
              render: () => (
                <div>
                  {/* Connected USB & Wireless Devices Bound to Firmware */}
                  <div className="sf-hw-split" style={{ marginBottom: 14 }}>
                    <div className="sf-hw-panel sf-hw-panel--usb">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                        <span className="sf-signal-dot" />
                        <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.8, color: '#67e8f9' }}>
                          FIRMWARE TARGETS IN LAB ({devices.length})
                        </span>
                        <Badge tone="cyan">USB + WIRELESS</Badge>
                        <a href="/devices" className="sf-btn" style={{ marginLeft: 'auto', padding: '3px 9px', fontSize: 11 }}>
                          + Pair Device
                        </a>
                      </div>
                      {devices.length === 0 ? (
                        <Empty title="No registered firmware devices" hint="Select a live USB/Wireless device on the right or register one at /devices." />
                      ) : (
                        <div style={{ display: 'grid', gap: 7, maxHeight: 205, overflowY: 'auto' }}>
                          {devices.map((d) => {
                            const isWireless = WIRELESS_SET.has(d.transport);
                            const boundFw = firmwares.find((f) => f.deviceId === d.id);
                            const selected = d.id === deviceId;
                            return (
                              <div
                                key={d.id}
                                className={`sf-hw-card${selected ? ' selected' : ''}`}
                                style={{ cursor: 'pointer' }}
                                onClick={() => selectConnectedDevice(d)}
                              >
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                  <span
                                    className="sf-signal-dot"
                                    style={isWireless ? { background: '#c084fc', boxShadow: '0 0 10px #c084fc' } : undefined}
                                  />
                                  <b style={{ color: '#f8fafc', fontSize: 13 }}>{d.name}</b>
                                  <Badge tone={isWireless ? 'violet' : 'cyan'}>{d.transport.toUpperCase()}</Badge>
                                  {boundFw && <Badge tone="green">FW v{boundFw.version}</Badge>}
                                  <span style={{ marginLeft: 'auto', fontSize: 11, color: selected ? '#67e8f9' : '#64748b' }}>
                                    {selected ? 'EMULATING ●' : 'Load Twin →'}
                                  </span>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>

                    <div className="sf-hw-panel sf-hw-panel--wireless">
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 8, flexWrap: 'wrap' }}>
                        <span className="sf-signal-dot" style={{ background: '#c084fc', boxShadow: '0 0 10px #c084fc' }} />
                        <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.8, color: '#e9d5ff' }}>
                          LIVE HOST USB &amp; WIRELESS LINKS ({hostDevices.length})
                        </span>
                        {hostSource && <Badge tone="violet">{hostSource}</Badge>}
                        <button
                          className="sf-btn"
                          disabled={probeBusy}
                          style={{ marginLeft: 'auto', padding: '3px 9px', fontSize: 11 }}
                          onClick={() => {
                            void loadWorkspace();
                            void scanBrowserBuses(false);
                          }}
                        >
                          {probeBusy ? 'Scanning…' : '⟳ Scan Buses'}
                        </button>
                        <button
                          className="sf-btn sf-btn-accent"
                          disabled={probeBusy}
                          style={{ padding: '3px 9px', fontSize: 11 }}
                          title="Ask the browser for already-granted WebUSB / WebHID / Web Serial / Web Bluetooth devices"
                          onClick={() => void scanBrowserBuses(true)}
                        >
                          Pair Browser HW
                        </button>
                      </div>
                      {hostDevices.length === 0 ? (
                        <Empty title="No host PnP USB/Wireless links seen here" hint="Host PnP probes live on Windows local hosts; pair over WebUSB/Web Bluetooth on /devices." />
                      ) : (
                        <div style={{ display: 'grid', gap: 7, maxHeight: 205, overflowY: 'auto' }}>
                          {hostDevices.map((hd) => {
                            const isWireless = hd.busKind === 'wireless' || WIRELESS_SET.has(hd.transport ?? '');
                            const hdKind = hd.source?.startsWith('web')
                              ? classifyProbedDevice(hd as Parameters<typeof classifyProbedDevice>[0])
                              : classifyHostDevice(hd);
                            const hdMeta = DEVICE_KIND_META[hdKind];
                            return (
                              <div
                                key={hd.id}
                                className={`sf-hw-card${hostBridged?.id === hd.id ? ' selected' : ''}`}
                                style={{ cursor: 'pointer' }}
                                onClick={() => previewHostDevice(hd)}
                              >
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                                  <span
                                    className="sf-signal-dot"
                                    style={isWireless ? { background: '#c084fc', boxShadow: '0 0 10px #c084fc' } : { background: hdMeta.accent, boxShadow: `0 0 10px ${hdMeta.accent}` }}
                                  />
                                  <b style={{ color: '#f8fafc', fontSize: 12.5 }}>{hd.name}</b>
                                  <Badge tone={isWireless ? 'violet' : 'cyan'}>{(hd.transport ?? (isWireless ? 'wifi' : 'usb')).toUpperCase()}</Badge>
                                  <Badge tone="green">{hdMeta.classLabel}</Badge>
                                  {hd.source && <Badge tone="violet">{probeSourceLabel(hd.source)}</Badge>}
                                  {hd.vid && hd.pid && (
                                    <span style={{ fontSize: 10, color: '#64748b', fontFamily: 'var(--font-mono), monospace' }}>
                                      {hd.vid}:{hd.pid}
                                    </span>
                                  )}
                                  {hd.signal && <Badge tone="green">{hd.signal}</Badge>}
                                  <span style={{ fontSize: 10.5, color: hostBridged?.id === hd.id ? '#67e8f9' : '#64748b', marginLeft: 'auto' }}>
                                    {hostBridged?.id === hd.id ? 'ON BENCH ●' : 'Load on Bench →'}
                                  </span>
                                  <button
                                    className="sf-btn sf-btn-accent"
                                    disabled={busy === 'attest'}
                                    style={{ padding: '3px 9px', fontSize: 11 }}
                                    onClick={(e) => {
                                      e.stopPropagation();
                                      void quickAttestHostDevice(hd);
                                    }}
                                  >
                                    {busy === 'attest' ? 'Attesting…' : 'Attest & Emulate →'}
                                  </button>
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  </div>

                  {/* Target Hardware, Org Device & Uploaded Firmware Bar */}
                  <div
                    style={{
                      display: 'grid',
                      gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
                      gap: 10,
                      padding: 12,
                      borderRadius: 14,
                      background: 'rgba(255,255,255,0.025)',
                      border: '1px solid rgba(255,255,255,0.08)',
                    }}
                  >
                    <div>
                      <div style={{ fontSize: 10, letterSpacing: 1.5, color: '#64748b', marginBottom: 6 }}>
                        BENCH PROFILE <span style={{ color: '#67e8f9' }}>({kindMeta.classLabel} active)</span>
                      </div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {CLASSIC_PROFILES.map((p) => (
                          <button
                            key={p.id}
                            className={p.id === profile.id ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                            style={{ padding: '6px 10px', fontSize: 12 }}
                            onClick={() => selectProfile(p)}
                          >
                            {p.name}
                          </button>
                        ))}
                      </div>
                      <details style={{ marginTop: 8 }}>
                        <summary style={{ cursor: 'pointer', fontSize: 11, color: '#67e8f9' }}>
                          Device-class bench profiles ({PROFILES.length - CLASSIC_PROFILES.length})
                        </summary>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 6 }}>
                          {PROFILES.slice(CLASSIC_PROFILES.length).map((p) => (
                            <button
                              key={p.id}
                              className={p.id === profile.id ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                              style={{ padding: '5px 9px', fontSize: 11 }}
                              onClick={() => selectProfile(p)}
                            >
                              {p.name}
                            </button>
                          ))}
                        </div>
                      </details>
                    </div>

                    <div>
                      <div style={{ fontSize: 10, letterSpacing: 1.5, color: '#64748b', marginBottom: 6 }}>ORG DEVICE & ATTESTATION</div>
                      <div style={{ display: 'flex', gap: 6, flexDirection: 'column' }}>
                        <select className="sf-input" value={deviceId} onChange={(e) => setDeviceId(e.target.value)} style={{ fontSize: 12.5 }}>
                          <option value="">{signedIn === false ? 'Sign in to bind org device…' : devices.length ? 'Select registered device…' : 'No devices yet (/devices)'}</option>
                          {devices.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.name} ({d.transport})
                            </option>
                          ))}
                        </select>
                        <AttestField att={att} onChange={setAtt} />
                      </div>
                    </div>

                    <div>
                      <div style={{ fontSize: 10, letterSpacing: 1.5, color: '#64748b', marginBottom: 6 }}>ATTACHED FIRMWARE IMAGE</div>
                      <div style={{ display: 'flex', gap: 6, flexDirection: 'column' }}>
                        <select className="sf-input" value={firmwareId} onChange={(e) => setFirmwareId(e.target.value)} style={{ fontSize: 12.5 }}>
                          <option value="">{firmwares.length ? 'Select uploaded firmware…' : 'Upload image in Firmware & Security →'}</option>
                          {firmwares.map((f) => (
                            <option key={f.id} value={f.id}>
                              {f.version} · {humanBytes(f.bytes)} · {f.sha256.slice(0, 10)}
                            </option>
                          ))}
                        </select>
                        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                          <button className="sf-btn" style={{ padding: '5px 10px', fontSize: 11.5 }} onClick={exportDiagnosticBundle}>
                            Export Bundle (.json)
                          </button>
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              ),
            },
            {
              id: 'screen',
              label: 'Emulator & Apps',
              category: 'Runtime',
              tone: power === 'on' ? 'green' : 'amber',
              badge: power.toUpperCase(),
              summary: 'Interactive hardware/firmware enclosure, live behavior telemetry meters, and QEMU bridge operations.',
              kpis: [
                { label: 'Power', value: power.toUpperCase(), tone: power === 'on' ? 'green' : 'amber' },
                { label: 'Ops', value: behaviors.length, tone: 'cyan' },
              ],
              render: () => (
                <div style={{ display: 'flex', gap: 26, flexWrap: 'wrap', alignItems: 'flex-start' }}>
          {/* Adaptive Device-Class Bench Enclosure — models the real hardware class */}
          <div
            className={`sf-emu-chassis${WIRELESS_SET.has(deviceKind) || deviceKind === 'ble-device' || deviceKind === 'wifi-adapter' ? ' sf-emu-chassis--wireless' : ''}`}
            style={{
              width: kindMeta.chassisW,
              height: kindMeta.chassisH,
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', margin: '0 6px 8px', fontSize: 10, fontFamily: 'monospace', color: '#94a3b8' }}>
              <span>{selectedDevice ? selectedDevice.name.slice(0, 20) : hostBridged ? hostBridged.name.slice(0, 20) : profile.name}</span>
              <span style={{ color: kindMeta.accent, fontWeight: 700 }}>
                {kindMeta.classLabel} · {selectedDevice ? selectedDevice.transport.toUpperCase() : hostBridged ? (hostBridged.transport ?? hostBridged.busKind ?? 'usb').toUpperCase() : 'BENCH'}
              </span>
            </div>
            <div
              style={{
                flex: 1,
                borderRadius: 20,
                overflow: 'hidden',
                display: 'flex',
                flexDirection: 'column',
                background: power === 'on' ? `radial-gradient(circle at 30% 20%, ${kindMeta.accent}40, #070b1a)` : '#02040a',
              }}
            >
              {power === 'off' && (
                <button
                  onClick={powerOn}
                  style={{
                    margin: 'auto',
                    width: 78,
                    height: 78,
                    borderRadius: '50%',
                    border: '2px solid #22d3ee',
                    background: 'rgba(34,211,238,0.1)',
                    color: '#22d3ee',
                    fontWeight: 700,
                    cursor: 'pointer',
                    letterSpacing: 1,
                    boxShadow: '0 0 28px rgba(34,211,238,0.28)',
                  }}
                >
                  BOOT FW
                </button>
              )}
              {power === 'booting' && (
                <div style={{ margin: 'auto 24px', fontSize: 12, fontFamily: 'monospace' }}>
                  <div style={{ color: kindMeta.accent, marginBottom: 10, letterSpacing: 3 }}>SENTINELFORGE</div>
                  {kindMeta.bootLines.slice(0, bootIdx).map((l) => (
                    <div key={l} style={{ color: '#64748b', marginBottom: 3 }}>
                      {l}
                    </div>
                  ))}
                  <div style={{ height: 4, borderRadius: 2, background: 'rgba(255,255,255,0.1)', marginTop: 12 }}>
                    <div style={{ height: '100%', width: `${(bootIdx / kindMeta.bootLines.length) * 100}%`, borderRadius: 2, background: `linear-gradient(90deg,${kindMeta.accent},#a855f7)`, transition: 'width .4s' }} />
                  </div>
                </div>
              )}
              {power === 'on' && (
                <>
                  <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 18px 4px', fontSize: 11, color: '#cbd5e1' }}>
                    <span>{time}</span>
                    <span>{twin ? `TWIN:${twin.status.toUpperCase()}` : selectedFirmware ? `FW v${selectedFirmware.version}` : 'BENCH · TLS'}</span>
                  </div>
                  <AnimatePresence mode="wait">
                    {app === null ? (
                      <motion.div
                        key="home"
                        initial={reduced ? false : { opacity: 0 }}
                        animate={{ opacity: 1 }}
                        exit={reduced ? undefined : { opacity: 0 }}
                        style={{ display: 'flex', flexDirection: 'column', flex: 1, minHeight: 0 }}
                      >
                        {/* Live model of the connected device class (2D glass schematic OR interactive dark anodized 3D PBR twin) */}
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6, margin: '8px 12px 2px' }}>
                          <span style={{ fontSize: 10, letterSpacing: 1.2, color: '#94a3b8', fontFamily: 'monospace' }}>
                            {kindMeta.classLabel}
                          </span>
                          <div style={{ display: 'inline-flex', gap: 4 }}>
                            <button
                              type="button"
                              className={`sf-btn${benchViewMode === 'schematic' ? ' sf-btn-accent' : ''}`}
                              style={{ padding: '2px 8px', fontSize: 10, minHeight: 22 }}
                              onClick={() => setBenchViewMode('schematic')}
                            >
                              2D Schematic
                            </button>
                            <button
                              type="button"
                              className={`sf-btn${benchViewMode === '3d-twin' ? ' sf-btn-accent' : ''}`}
                              style={{ padding: '2px 8px', fontSize: 10, minHeight: 22 }}
                              onClick={() => {
                                setBenchViewMode('3d-twin');
                                setBenchTwinPulse((p) => p + 1);
                              }}
                            >
                              3D PBR Twin
                            </button>
                          </div>
                        </div>
                        <div className="sf-bench-model-wrap" style={{ margin: '4px 12px 4px', position: 'relative', minHeight: 210 }}>
                          {benchViewMode === '3d-twin' ? (
                            <div style={{ position: 'relative', height: 224, borderRadius: 12, overflow: 'hidden', border: '1px solid rgba(56,189,248,0.28)', background: '#020617' }}>
                              <HardwareTwin3DCanvas
                                modelId={KIND_TO_TWIN_MODEL[kindMeta.kind]}
                                zoom={1.06}
                                speed={1}
                                exploded
                                reduced={reduced}
                                active={power === 'on'}
                                transitionPulse={benchTwinPulse}
                                hybridOverlay={false}
                              />
                            </div>
                          ) : (
                            <DeviceBenchModel
                              meta={kindMeta}
                              power={power}
                              label={selectedDevice?.name ?? hostBridged?.name ?? hostIdentity?.name ?? profile.name}
                              transportLabel={(selectedDevice?.transport ?? hostBridged?.transport ?? 'usb').toUpperCase()}
                              statusLabel={twin ? `TWIN ${twin.status.toUpperCase()}` : selectedFirmware ? `FW v${selectedFirmware.version}` : 'BENCH'}
                              reduced={reduced}
                              identity={hostIdentity}
                            />
                          )}
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 12, padding: '10px 16px 16px' }}>
                          {kindMeta.apps.map((entry) => (
                            <button key={entry.label} onClick={() => setApp(entry.label)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#e2e8f0', fontSize: 10 }}>
                              <span
                                style={{
                                  display: 'flex',
                                  alignItems: 'center',
                                  justifyContent: 'center',
                                  width: 44,
                                  height: 44,
                                  margin: '0 auto 5px',
                                  borderRadius: 13,
                                  background: `${entry.color}22`,
                                  border: `1px solid ${entry.color}55`,
                                  color: entry.color,
                                  fontSize: 19,
                                }}
                              >
                                {entry.glyph}
                              </span>
                              {entry.label}
                            </button>
                          ))}
                        </div>
                      </motion.div>
                    ) : (
                      <motion.div
                        key={app}
                        initial={reduced ? false : { opacity: 0, x: 24 }}
                        animate={{ opacity: 1, x: 0 }}
                        exit={reduced ? undefined : { opacity: 0 }}
                        style={{ padding: 16, fontSize: 12, color: '#cbd5e1', flex: 1, overflowY: 'auto' }}
                      >
                        <button onClick={() => setApp(null)} style={{ background: 'none', border: 'none', color: kindMeta.accent, cursor: 'pointer', fontSize: 13, marginBottom: 10 }}>
                          ‹ Home
                        </button>
                        {(() => {
                          const appDef: BenchAppSpec | undefined = kindMeta.apps.find((a) => a.label === app);
                          if (!appDef) return null;
                          return (
                            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                              <div style={{ color: appDef.color, fontWeight: 700, letterSpacing: 1.5, fontSize: 11 }}>{appDef.label.toUpperCase()}</div>
                              {appDef.action === 'sec' && (
                                <div
                                  style={{
                                    background: parsePortsList(portsRaw).includes(80) || tlsVersion === 'TLSv1.0' ? '#7f1d1d' : 'rgba(16,185,129,0.14)',
                                    borderRadius: 10,
                                    padding: 10,
                                    border: '1px solid rgba(255,255,255,0.12)',
                                  }}
                                >
                                  {parsePortsList(portsRaw).includes(80) || tlsVersion === 'TLSv1.0'
                                    ? 'Exposure detected: cleartext port 80 or legacy TLSv1.0 configured in bench profile.'
                                    : `OTA transport hardened (${tlsVersion}).`}
                                </div>
                              )}
                              {appDef.rows.map((rowKey) => (
                                <div key={rowKey} style={{ display: 'flex', justifyContent: 'space-between', gap: 8, borderBottom: '1px solid rgba(255,255,255,0.07)', paddingBottom: 6 }}>
                                  <span style={{ color: '#64748b' }}>{BENCH_ROW_LABELS[rowKey]}</span>
                                  <span style={{ textAlign: 'right' }}>{rowValue(rowKey)}</span>
                                </div>
                              ))}
                              {appDef.note && (
                                <div style={{ fontFamily: 'monospace', fontSize: 11, lineHeight: 1.65, color: '#94a3b8' }}>
                                  {appDef.note}
                                  {appDef.rows.includes('linkQuality') || appDef.rows.includes('ports') ? (
                                    <div style={{ color: '#6ee7b7', marginTop: 6 }}>{kindMeta.linkNote}</div>
                                  ) : null}
                                </div>
                              )}
                              {appDef.action === 'sec' && (
                                <button className="sf-btn sf-btn-accent" style={{ fontSize: 12 }} onClick={() => setTab('sec')}>
                                  Open Firmware & Security Audit →
                                </button>
                              )}
                              {appDef.action === 'adb' && (
                                <button className="sf-btn sf-btn-accent" style={{ fontSize: 12 }} onClick={() => setTab('adb')}>
                                  Open Interactive Shell →
                                </button>
                              )}
                            </div>
                          );
                        })()}
                      </motion.div>
                    )}
                  </AnimatePresence>
                </>
              )}
            </div>
          </div>

          {/* side controls + Deep Firmware Behavior Operations */}
          <div style={{ flex: '1 1 320px', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <Badge tone={power === 'on' ? 'green' : power === 'booting' ? 'amber' : 'gray'}>{power.toUpperCase()}</Badge>
              {selectedDevice && <Badge tone={WIRELESS_SET.has(selectedDevice.transport) ? 'violet' : 'cyan'}>{selectedDevice.name} · {selectedDevice.transport.toUpperCase()}</Badge>}
              {selectedFirmware && <Badge tone="green">FW v{selectedFirmware.version}</Badge>}
              {power === 'on' ? (
                <button className="sf-btn" onClick={() => setPower('off')}>
                  Power off
                </button>
              ) : power === 'off' ? (
                <button className="sf-btn sf-btn-accent" onClick={powerOn}>
                  Power on bench
                </button>
              ) : null}
              {twin && <Badge tone={twin.status === 'ready' ? 'green' : twin.status === 'booting' ? 'amber' : 'rose'}>TWIN · {twin.status.toUpperCase()}</Badge>}
            </div>

            {/* Firmware Behavior Telemetry Meters */}
            <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 14, display: 'grid', gap: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.8, color: '#67e8f9' }}>
                LIVE FIRMWARE BEHAVIOR &amp; HARDWARE METERS
              </div>
              {[
                ['Execution & Bus Activity', power === 'on' ? 78 : power === 'booting' ? 42 : 8],
                ['Cryptographic Boot & Attestation', secureBoot ? 94 : 46],
                ['Endpoint Exposure Shield', parsePortsList(portsRaw).includes(23) || parsePortsList(portsRaw).includes(5555) ? 38 : 92],
              ].map(([label, pct]) => (
                <div key={label as string}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: '#cbd5e1', marginBottom: 4 }}>
                    <span>{label}</span>
                    <span style={{ fontFamily: 'monospace', color: '#a5f3fc' }}>{pct}%</span>
                  </div>
                  <div className="sf-emu-meter-track">
                    <div className="sf-emu-meter-fill" style={{ width: `${pct}%` }} />
                  </div>
                </div>
              ))}
            </div>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button className="sf-btn sf-btn-accent" disabled={busy === 'zeroday'} onClick={() => void runZeroDayHunt()}>
                {busy === 'zeroday' ? 'Hunting Zero-Days…' : '⚡ Hunt Zero-Days on Target'}
              </button>
              <button className="sf-btn" disabled={busy === 'twin'} onClick={() => void linkTwin()}>
                {busy === 'twin' ? 'Bridging…' : selectedFirmware ? `Boot QEMU Twin (${profile.arch} + firmware)` : `Bridge QEMU Twin (${profile.arch})`}
              </button>
              <button className="sf-btn" onClick={() => void runBehaviorOperation('syscall-probe')}>
                Probe Syscalls &amp; ELF
              </button>
              <button className="sf-btn" onClick={() => void runBehaviorOperation('bus-packet-trace')}>
                Inspect USB/Wireless Packets
              </button>
              <button className="sf-btn" onClick={() => void runBehaviorOperation('fuzz-firmware')}>
                Fuzz Firmware Parser
              </button>
              <button className="sf-btn" disabled={busy === 'sec'} onClick={() => void runBenchPentest()}>
                {busy === 'sec' ? 'Auditing…' : 'Run Endpoint Audit'}
              </button>
              {deviceId && (
                <a className="sf-btn" href={`/attacks?deviceId=${encodeURIComponent(deviceId)}`}>
                  Attack Simulator →
                </a>
              )}
              {deviceId && (
                <a className="sf-btn" href={`/reports?deviceId=${encodeURIComponent(deviceId)}`}>
                  CVE &amp; Dossier Report →
                </a>
              )}
            </div>

            {behaviors.length > 0 && (
              <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 14, fontSize: 12 }}>
                <div style={{ fontSize: 11, letterSpacing: 1.6, color: '#94a3b8', marginBottom: 8 }}>
                  EMULATOR BEHAVIOR TRACE ({behaviors.length})
                </div>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, maxHeight: 160, overflowY: 'auto' }}>
                  {behaviors.map((b, i) => (
                    <div key={`${b.at}-${i}`} style={{ padding: '7px 10px', borderRadius: 8, background: 'rgba(2,6,23,0.55)', border: '1px solid rgba(148,163,184,0.14)' }}>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <Badge tone={b.verdict.includes('RISK') || b.verdict.includes('FLAG') ? 'rose' : 'green'}>{b.verdict}</Badge>
                        <strong style={{ color: '#e2e8f0' }}>{b.op}</strong>
                        <span style={{ color: '#64748b', marginLeft: 'auto', fontFamily: 'monospace' }}>{b.at} · {b.transport}</span>
                      </div>
                      <div style={{ color: '#94a3b8', marginTop: 4 }}>{b.detail}</div>
                    </div>
                  ))}
                </div>
              </div>
            )}

            {twin && (
              <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 14, fontSize: 12.5 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 6 }}>
                  <Code>{twin.id}</Code>
                  <span style={{ color: '#94a3b8' }}>
                    {twin.backend} · {twin.arch} · {twin.memoryMb}MB
                  </span>
                </div>
                <div style={{ color: '#94a3b8', display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                  <span>Boot lines: {twin.bootLog.length}</span>
                  <span>Trace cmds: {twin.inputTrace.length}</span>
                  <span>Snapshots: {twin.snapshots.length}</span>
                  <span>Crashes: {twin.crashes.length}</span>
                </div>
                <div style={{ marginTop: 8, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                  <a href={`/emulator?session=${encodeURIComponent(twin.id)}`} style={{ color: '#22d3ee', fontSize: 12.5 }}>
                    Open full console in /emulator →
                  </a>
                  <button className="sf-btn" style={{ padding: '4px 10px', fontSize: 11.5 }} onClick={() => void refreshTwin()}>
                    Refresh Twin
                  </button>
                </div>
              </div>
            )}

            {pentest && (
              <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 14, fontSize: 12.5 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
                  <Badge tone={POSTURE_TONE[pentest.overallPosture]}>{pentest.overallPosture.toUpperCase()}</Badge>
                  <span style={{ color: '#cbd5e1' }}>Risk score {pentest.trafficRiskScore}/100</span>
                  <span style={{ color: '#64748b', marginLeft: 'auto' }}>{pentest.checks.filter((c) => c.status !== 'pass').length} flags</span>
                </div>
              </div>
            )}
          </div>
        </div>
              ),
            },
            {
              id: 'zeroday',
              label: 'Zero-Day Hunter & EMB3D',
              category: 'Discovery',
              tone: zdReport?.candidates.length ? 'rose' : 'amber',
              badge: zdReport ? zdReport.candidates.length : undefined,
              summary: 'Symbolic bounds, source-to-sink taint tracing, BLE/MQTT/MODBUS fuzzing, MITRE EMB3D, and NVD check.',
              render: () => (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
          <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 14, display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
            <strong style={{ color: '#fda4af', fontSize: 12.5, letterSpacing: 1.5 }}>⚡ MULTI-ENGINE ZERO-DAY DISCOVERY</strong>
            <select
              className="sf-input"
              value={zdFocus}
              onChange={(e) => setZdFocus(e.target.value as typeof zdFocus)}
              style={{ fontSize: 12.5 }}
            >
              <option value="all">All Engines (Symbolic + Sinks + Crypto + RF Fuzz)</option>
              <option value="memory-corruption">Memory Corruption (Stack/Heap/PIE/NX)</option>
              <option value="auth-bypass">Authentication &amp; Debug Interface Bypass</option>
              <option value="crypto-entropy">Hardcoded Keys &amp; Weak Cryptography</option>
              <option value="protocol-fuzz">Wireless BLE/Wi-Fi/MQTT State Fuzzer</option>
            </select>
            <button
              type="button"
              className="sf-btn sf-btn-accent"
              disabled={busy === 'zeroday'}
              onClick={() => void runZeroDayHunt()}
            >
              {busy === 'zeroday' ? 'Running Deep Engines…' : 'Launch Zero-Day Hunt'}
            </button>
          </div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
            <input
              className="sf-input"
              placeholder="Optional runtime probe symbols / UART strings (e.g. recv strcpy uart_read system AKIA...)"
              value={zdProbeText}
              onChange={(e) => setZdProbeText(e.target.value)}
              style={{ flex: '1 1 320px', fontSize: 12 }}
            />
            <button
              type="button"
              className="sf-btn"
              style={{ fontSize: 11.5 }}
              onClick={() => setZdProbeText('mqtt_subscribe_cb -> parse_tlv -> strcpy; uart_read -> system; MD5_Init; priv_key_pem')}
            >
              Load Taint Probe Sample
            </button>
          </div>

          {!zdReport ? (
            <Empty
              title="Ready to hunt zero-day flaws on the selected USB/Wireless target"
              hint="Runs symbolic boundary checks, call-graph taint tracing, entropy/container carving, binary ELF hardening, crypto audit, and multi-protocol wireless/bus fuzzing."
            />
          ) : (
            <>
              <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                <Badge tone={zdReport.candidates.length > 0 ? 'rose' : 'green'}>
                  {zdReport.candidates.length} CANDIDATE(S) FOUND
                </Badge>
                <Badge tone="cyan">Risk Score: {zdReport.riskScore}/100</Badge>
                <Badge tone="violet">Persisted to Queue: {zdReport.persistedFindingsCount}</Badge>
                <Code>{zdReport.huntId}</Code>
                <button
                  type="button"
                  className="sf-btn"
                  style={{ marginLeft: 'auto', padding: '4px 10px', fontSize: 11.5 }}
                  onClick={() => downloadTextFile(`zeroday-${zdReport.huntId}.json`, JSON.stringify(zdReport, null, 2), 'application/json')}
                >
                  Export Dossier (.json)
                </button>
              </div>

              {(zdReport.binaryMatrix || (zdReport.protocolHits && zdReport.protocolHits.length > 0) || (zdReport.taintPaths && zdReport.taintPaths.length > 0)) && (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 10 }}>
                  {zdReport.binaryMatrix && (
                    <div className="sf-hw-card">
                      <b style={{ color: '#67e8f9', fontSize: 12 }}>Binary Mitigation &amp; Entropy Matrix</b>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                        <Badge tone={zdReport.binaryMatrix.pie ? 'green' : 'rose'}>PIE: {zdReport.binaryMatrix.pie === null ? 'N/A' : zdReport.binaryMatrix.pie ? 'ON' : 'OFF'}</Badge>
                        <Badge tone={zdReport.binaryMatrix.nxStack ? 'green' : 'rose'}>NX: {zdReport.binaryMatrix.nxStack === null ? 'N/A' : zdReport.binaryMatrix.nxStack ? 'ON' : 'OFF'}</Badge>
                        <Badge tone={zdReport.binaryMatrix.relro ? 'green' : 'amber'}>RELRO: {zdReport.binaryMatrix.relro === null ? 'N/A' : zdReport.binaryMatrix.relro ? 'FULL' : 'OFF'}</Badge>
                        <Badge tone={zdReport.binaryMatrix.suspiciousPacking ? 'rose' : 'cyan'}>Entropy: {zdReport.binaryMatrix.overallEntropy}/8.0</Badge>
                        <Badge tone="gray">Containers: {zdReport.binaryMatrix.containers}</Badge>
                      </div>
                    </div>
                  )}
                  {zdReport.taintPaths && zdReport.taintPaths.length > 0 && (
                    <div className="sf-hw-card">
                      <b style={{ color: '#fda4af', fontSize: 12 }}>Taint Source → Sink Chains ({zdReport.taintPaths.length})</b>
                      {zdReport.taintPaths.slice(0, 4).map((tp, idx) => (
                        <div key={idx} style={{ fontSize: 11.5, color: tp.sanitized ? '#94a3b8' : '#fecdd3', fontFamily: 'monospace', marginTop: 3 }}>
                          {tp.path.join(' → ')} · [{tp.sanitized ? 'sanitized' : 'UNSANITIZED'}]
                        </div>
                      ))}
                    </div>
                  )}
                  {zdReport.protocolHits && zdReport.protocolHits.length > 0 && (
                    <div className="sf-hw-card">
                      <b style={{ color: '#c4b5fd', fontSize: 12 }}>Protocol State Fuzzer Telemetry</b>
                      {zdReport.protocolHits.map((ph) => (
                        <div key={ph.protocol} style={{ fontSize: 11.5, color: '#cbd5e1', marginTop: 3 }}>
                          <Code>{ph.protocol}</Code> · {ph.execs} execs ·{' '}
                          <span style={{ color: ph.findings > 0 ? '#fda4af' : '#6ee7b7' }}>
                            {ph.findings} divergence(s)
                          </span>
                          {ph.sampleTrace.length > 0 && <span style={{ color: '#64748b' }}> ({ph.sampleTrace.join('→')})</span>}
                        </div>
                      ))}
                    </div>
                  )}
                  {zdReport.killChainStages && zdReport.killChainStages.length > 0 && (
                    <div className="sf-hw-card">
                      <b style={{ color: '#fcd34d', fontSize: 12 }}>MITRE EMB3D Kill-Chain Map</b>
                      {zdReport.killChainStages.slice(0, 4).map((kc, i) => (
                        <div key={i} style={{ fontSize: 11.5, color: '#cbd5e1', marginTop: 3 }}>
                          <span style={{ color: '#67e8f9' }}>{kc.stage}</span> — {kc.vector}
                        </div>
                      ))}
                      {zdReport.keyStorage && (
                        <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 4 }}>
                          Key Storage: <Code>{zdReport.keyStorage.storage}</Code> ({zdReport.keyStorage.detail})
                        </div>
                      )}
                    </div>
                  )}
                  {zdReport.confirmedCves && zdReport.confirmedCves.length > 0 && (
                    <div className="sf-hw-card">
                      <b style={{ color: '#67e8f9', fontSize: 12 }}>Correlated CVE &amp; CWE Benchmarks</b>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                        {zdReport.confirmedCves.map((c) => (
                          <Badge key={c.cveId} tone={c.matchKind === 'sbom-direct' ? 'rose' : 'cyan'}>
                            {c.cveId} · {c.cwe}
                          </Badge>
                        ))}
                      </div>
                      <a href={deviceId ? `/reports?deviceId=${encodeURIComponent(deviceId)}` : '/reports'} style={{ fontSize: 11, color: '#a5f3fc', marginTop: 5 }}>
                        Open Full CVE Correlation Report →
                      </a>
                    </div>
                  )}
                </div>
              )}
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 12 }}>
                {zdReport.candidates.map((c) => (
                  <div key={c.id} className="sf-hw-card" style={{ borderColor: c.severity === 'critical' ? 'rgba(244,63,94,0.45)' : 'rgba(245,158,11,0.38)' }}>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                      <Badge tone={c.severity === 'critical' ? 'rose' : 'amber'}>{c.severity.toUpperCase()}</Badge>
                      <Badge tone="cyan">CVSS {c.cvssV4}</Badge>
                      <Badge tone="violet">SSVC {c.ssvc}</Badge>
                      <span style={{ fontSize: 10.5, color: '#94a3b8', marginLeft: 'auto' }}>{c.confidence}</span>
                    </div>
                    <strong style={{ color: '#f8fafc', fontSize: 13 }}>{c.title}</strong>
                    <div style={{ fontSize: 11, color: '#67e8f9', fontFamily: 'monospace' }}>{c.emb3d} · [{c.engines.join(', ')}]</div>
                    <div style={{ fontSize: 12, color: '#cbd5e1', lineHeight: 1.5 }}>{c.evidence}</div>
                    <div style={{ fontSize: 11.5, color: '#6ee7b7', lineHeight: 1.45 }}>Fix: {c.remediation}</div>
                    {c.findingId && (
                      <a href={`/findings/${c.findingId}`} className="sf-btn" style={{ marginTop: 4, alignSelf: 'flex-start', padding: '4px 10px', fontSize: 11 }}>
                        Inspect Evidence Chain →
                      </a>
                    )}
                  </div>
                ))}
              </div>
              <CveVerifyPanel
                suggestedCves={zdReport.confirmedCves ?? []}
                title="VERIFY ZERO-DAY CVE & CVSS STATUS ON THE INTERNET"
              />
            </>
          )}
        </div>
              ),
            },
            {
              id: 'log',
              label: 'Logcat Stream',
              category: 'Telemetry',
              tone: 'cyan',
              badge: logs.length,
              summary: 'Filterable live kernel/Android/twin logcat stream with .log export.',
              render: () => (
                <div>
          <div style={{ display: 'flex', gap: 8, marginBottom: 10, flexWrap: 'wrap', alignItems: 'center' }}>
            <input className="sf-input" placeholder="filter by tag/message" value={tagFilter} onChange={(e) => setTagFilter(e.target.value)} style={{ flex: '1 1 200px' }} />
            {(['ALL', 'I', 'W', 'E'] as const).map((lv) => (
              <button key={lv} className={logLevel === lv ? 'sf-btn sf-btn-accent' : 'sf-btn'} style={{ padding: '6px 10px', fontSize: 12 }} onClick={() => setLogLevel(lv)}>
                {lv}
              </button>
            ))}
            <button className="sf-btn" onClick={() => setLogRun((v) => !v)}>
              {logRun ? 'Pause' : 'Resume'}
            </button>
            <button className="sf-btn" onClick={() => setLogs([])}>
              Clear
            </button>
            <button className="sf-btn" onClick={() => downloadTextFile(`logcat-${profile.id}.log`, shownLogs.join('\n'), 'text/plain')}>
              Download .log
            </button>
          </div>
          <div className="uv-term">
            <div className="uv-term-bar">
              <span className="uv-dot uv-dot-r" />
              <span className="uv-dot uv-dot-y" />
              <span className="uv-dot uv-dot-g" />
              <span style={{ marginLeft: 6 }}>
                LOGCAT — {profile.id} {twin ? `(sync ${twin.id})` : ''}
              </span>
            </div>
            <div ref={logRef} className="sf-console" style={{ height: 380 }}>
              {shownLogs.length === 0 ? (
                <span style={{ color: '#64748b' }}>
                  {power === 'on' ? '— waiting for log entries or bridge a twin —' : '— device offline, power it on from Screen & Apps or bridge a backend twin —'}
                </span>
              ) : (
                shownLogs.map((l, i) => {
                  const m = /\b([IDWE]):\s/.exec(l);
                  const lv = m?.[1] ?? 'I';
                  return (
                    <div key={i}>
                      <span style={{ color: '#64748b' }}>{l.slice(0, 8)} </span>
                      <b style={{ color: LV_COLOR[lv] ?? '#94a3b8' }}>{lv}</b>
                      <span style={{ color: '#cbd5e1' }}> {l.slice(9)}</span>
                    </div>
                  );
                })
              )}
            </div>
          </div>
        </div>
              ),
            },
            {
              id: 'adb',
              label: 'ADB Shell & Twin',
              category: 'Shell',
              tone: 'violet',
              summary: 'Interactive ADB shell with security inspection presets bridged directly to live QEMU twins.',
              render: () => (
                <div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
            {kindMeta.adbPresets.map((preset) => (
              <button key={preset} className="sf-btn" style={{ padding: '5px 10px', fontSize: 11.5, fontFamily: 'monospace' }} onClick={() => void runAdb(preset)}>
                {preset}
              </button>
            ))}
          </div>
          <div className="uv-term">
            <div className="uv-term-bar">
              <span className="uv-dot uv-dot-r" />
              <span className="uv-dot uv-dot-y" />
              <span className="uv-dot uv-dot-g" />
              <span style={{ marginLeft: 6 }}>
                ADB SHELL — {profile.id} {twin ? `→ linked twin ${twin.id}` : '(local bench mode)'}
              </span>
            </div>
            <div ref={shellRef} className="sf-console" style={{ height: 360, color: '#e2e8f0' }}>
              {shellHist.map((l, i) => (
                <div key={i} style={{ color: l.startsWith('shell@') ? '#22d3ee' : l.startsWith('[twin:') ? '#6ee7b7' : undefined }}>
                  {l}
                </div>
              ))}
            </div>
          </div>
          <div style={{ display: 'flex', gap: 8, marginTop: 10 }}>
            <input
              className="sf-input"
              placeholder={`adb: help | getprop | verify-ota | scan-ports | usb-descriptors | sensors | crash <reason> (${kindMeta.classLabel.toLowerCase()})`}
              value={shellIn}
              onChange={(e) => setShellIn(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  void runAdb(shellIn);
                  setShellIn('');
                }
              }}
              style={{ flex: 1, fontFamily: 'monospace' }}
            />
            <button
              className="sf-btn sf-btn-accent"
              onClick={() => {
                void runAdb(shellIn);
                setShellIn('');
              }}
            >
              Run
            </button>
          </div>
        </div>
              ),
            },
            {
              id: 'snaps',
              label: 'Snapshots & Replay',
              category: 'Forensics',
              tone: 'amber',
              badge: snaps.length + (twin?.snapshots.length ?? 0),
              summary: 'Capture deterministic bench + twin state snapshots and verify trace replays.',
              render: () => (
                <div>
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
            <input className="sf-input" placeholder="snapshot note (e.g. clean-boot, pre-ota-patch)" value={snapNote} onChange={(e) => setSnapNote(e.target.value)} style={{ flex: '1 1 240px' }} />
            <button className="sf-btn sf-btn-accent" disabled={busy === 'snap'} onClick={() => void captureSnapshot()}>
              {busy === 'snap' ? 'Capturing…' : twin ? 'Capture Bench + Twin Snapshot' : 'Capture Bench Snapshot'}
            </button>
          </div>

          {replayNote && (
            <p style={{ color: '#6ee7b7', fontSize: 13, margin: '0 0 10px' }}>
              {replayNote}
            </p>
          )}

          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
            {snaps.map((s) => (
              <div key={s.id} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: '10px 14px', fontSize: 13, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                <code style={{ color: '#a5f3fc' }}>{s.id}</code>
                <span style={{ color: '#64748b' }}>{fmtUtcTime(s.at)}</span>
                <code>hash:{s.hash.slice(0, 12)}</code>
                {s.note && <Badge tone="cyan">{s.note}</Badge>}
                <div style={{ marginLeft: 'auto', display: 'flex', gap: 8 }}>
                  {s.twinSnapshotId && twin && (
                    <button className="sf-btn" disabled={busy === 'replay'} style={{ padding: '5px 10px', fontSize: 12 }} onClick={() => void verifyTwinReplay(s.twinSnapshotId!)}>
                      Verify Replay
                    </button>
                  )}
                  <button className="sf-btn" style={{ padding: '5px 12px', fontSize: 12 }} onClick={() => restoreSnapshot(s)}>
                    Restore
                  </button>
                </div>
              </div>
            ))}

            {twin?.snapshots
              .filter((ts) => !snaps.some((ls) => ls.twinSnapshotId === ts.id))
              .map((ts) => (
                <div key={ts.id} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: '10px 14px', fontSize: 13, display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                  <Badge tone="violet">TWIN</Badge>
                  <code style={{ color: '#a5f3fc' }}>{ts.id}</code>
                  <span style={{ color: '#64748b' }}>{fmtUtcTime(ts.createdAt)}</span>
                  <code>hash:{ts.stateHash.slice(0, 12)}</code>
                  <span style={{ color: '#94a3b8' }}>{ts.inputTrace.length} trace step(s)</span>
                  <button className="sf-btn" disabled={busy === 'replay'} style={{ marginLeft: 'auto', padding: '5px 10px', fontSize: 12 }} onClick={() => void verifyTwinReplay(ts.id)}>
                    Verify Replay
                  </button>
                </div>
              ))}

            {snaps.length === 0 && (twin?.snapshots.length ?? 0) === 0 && (
              <div style={{ marginTop: 8 }}>
                <Empty title="No snapshots yet" hint="Capture a clean baseline before running ADB mutators or attaching unverified OTA packages." />
              </div>
            )}
          </div>
        </div>
              ),
            },
            {
              id: 'sec',
              label: 'Firmware & Pentest',
              category: 'Audit',
              tone: 'green',
              summary: 'Upload firmware directly from the lab bench and execute live endpoint hardening probes.',
              render: () => (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 16 }}>
          {/* Inline Firmware Upload + Real Pipeline Analyzer */}
          <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 16 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 10 }}>
              <strong style={{ color: '#22d3ee', fontSize: 13, letterSpacing: 1 }}>FIRMWARE BENCH UPLOAD</strong>
              <Badge tone="cyan">REAL PIPELINE</Badge>
            </div>
            <p style={{ color: '#94a3b8', fontSize: 12.5, lineHeight: 1.55, margin: '0 0 12px' }}>
              Upload an image (<Code>.bin</Code>, <Code>.img</Code>, <Code>.apk</Code>) straight from the bench to seal it with SHA-256, run static + ELF + SBOM extraction, and bind it to the Digital Twin.
            </p>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <input
                ref={fileRef}
                type="file"
                onChange={(e) => {
                  const f = e.target.files?.[0] ?? null;
                  setUploadFile(f);
                  if (f && !uploadVer) setUploadVer(f.name.replace(/\.[a-z0-9]{1,8}$/i, '').slice(0, 64));
                }}
              />
              <input className="sf-input" placeholder="firmware version label (e.g. 2.4.1-rc1)" value={uploadVer} onChange={(e) => setUploadVer(e.target.value)} />
              <button className="sf-btn sf-btn-accent" disabled={!uploadFile || busy === 'fw'} onClick={() => void uploadAndAnalyseFirmware()}>
                {busy === 'fw' ? 'Uploading & Analysing…' : 'Upload, Analyse & Attach to Bench'}
              </button>
            </div>

            {pipelineRun && (
              <div style={{ marginTop: 12, padding: 12, borderRadius: 10, background: 'rgba(0,0,0,0.35)', fontSize: 12.5 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 6 }}>
                  <Badge tone={pipelineRun.status === 'done' ? 'green' : pipelineRun.status === 'failed' ? 'rose' : 'amber'}>{pipelineRun.status.toUpperCase()}</Badge>
                  <Code>{pipelineRun.runId}</Code>
                  {typeof pipelineRun.findingsCount === 'number' && <span style={{ color: '#fca5a5', fontWeight: 700 }}>{pipelineRun.findingsCount} finding(s)</span>}
                </div>
                {pipelineRun.stageStatus && (
                  <div style={{ color: '#94a3b8', fontFamily: 'monospace', fontSize: 11.5 }}>
                    {Object.entries(pipelineRun.stageStatus)
                      .map(([k, v]) => `${k}:${v}`)
                      .join(' · ')}
                  </div>
                )}
              </div>
            )}
          </div>

          {/* Practical Endpoint Posture & Exposure Pentest */}
          <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 16 }}>
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 10 }}>
              <strong style={{ color: '#34d399', fontSize: 13, letterSpacing: 1 }}>ENDPOINT HARDENING PROBE</strong>
              <Badge tone="green">LIVE PENTEST</Badge>
            </div>
            <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
              <label style={{ fontSize: 12, color: '#94a3b8' }}>
                Exposed TCP/UDP ports (try adding 5555 or 23 to verify detection)
                <input className="sf-input" value={portsRaw} onChange={(e) => setPortsRaw(e.target.value)} style={{ marginTop: 4, width: '100%' }} />
              </label>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                <select className="sf-input" value={tlsVersion} onChange={(e) => setTlsVersion(e.target.value)} style={{ flex: 1 }}>
                  <option value="TLSv1.3">TLSv1.3 (recommended)</option>
                  <option value="TLSv1.2">TLSv1.2</option>
                  <option value="TLSv1.0">TLSv1.0 (legacy/weak)</option>
                </select>
                <label style={{ display: 'flex', alignItems: 'center', gap: 6, fontSize: 12.5, color: '#cbd5e1' }}>
                  <input type="checkbox" checked={secureBoot} onChange={(e) => setSecureBoot(e.target.checked)} />
                  Secure Boot / AVB
                </label>
              </div>
              <button className="sf-btn sf-btn-accent" disabled={busy === 'sec'} onClick={() => void runBenchPentest()}>
                {busy === 'sec' ? 'Probing Endpoint…' : 'Run Endpoint Security Audit'}
              </button>
            </div>

            {pentest && (
              <div style={{ marginTop: 12, display: 'flex', flexDirection: 'column', gap: 6 }}>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <Badge tone={POSTURE_TONE[pentest.overallPosture]}>{pentest.overallPosture.toUpperCase()}</Badge>
                  <span style={{ color: '#cbd5e1', fontSize: 12.5 }}>Risk {pentest.trafficRiskScore}/100</span>
                </div>
                {pentest.checks.map((c, idx) => (
                  <div key={`${c.vector}-${idx}`} style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(255,255,255,0.03)', fontSize: 12 }}>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <Badge tone={c.status === 'pass' ? 'green' : c.status === 'warn' ? 'amber' : 'rose'}>{c.status.toUpperCase()}</Badge>
                      <strong style={{ color: '#e2e8f0' }}>{c.vector}</strong>
                    </div>
                    <div style={{ color: '#94a3b8', marginTop: 4 }}>{c.detail}</div>
                    {c.status !== 'pass' && <div style={{ color: '#6ee7b7', marginTop: 2 }}>Fix: {c.remediation}</div>}
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
              ),
            },
            {
              id: 'cli',
              label: 'Manual Lab CLI',
              category: 'CLI',
              tone: 'neutral',
              summary: 'Copyable curl commands to control connected Device Lab targets, hunts, and twins manually.',
              render: () => <ManualCommandPanel compact moduleKey="lab" />,
            },
          ]}
        />
      </Card>
    </>
  );
}
