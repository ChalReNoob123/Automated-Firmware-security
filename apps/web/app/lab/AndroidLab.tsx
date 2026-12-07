'use client';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { Badge, Card, Code, Empty, glassGlow } from '../components/ui';
import { AttestField, SessionChip } from '../components/Gate';
import { apiFetch, getAccess } from '../lib/auth';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { fmtUtcTime } from '../lib/time';
import { triggerHaptic } from '../lib/xrControls';
import {
  PROFILES,
  buildLabDiagnosticBundle,
  djb2Hex,
  humanBytes,
  parsePortsList,
  runLocalAdbCommand,
  type DeviceItem,
  type EndpointAuditReport,
  type FirmwareItem,
  type LabProfile,
  type LabSnap,
  type PipelineRunDoc,
  type TwinSession,
} from './labHelpers';

const BOOT_LINES = [
  'bootloader: verifying vbmeta… OK',
  'bootloader: anti-rollback counter 7… OK',
  'kernel: Linux version 5.15.148-forge',
  'init: starting first stage…',
  'zygote64: preloading 4,102 classes…',
  'SystemServer: package manager ready',
  'SurfaceFlinger: composer ready',
  'launcher: home',
];

const BENCH_EVENTS: [string, string][] = [
  ['ActivityManager', 'I: Displayed com.android.settings/.Settings in +284ms'],
  ['adbd', 'D: USB/TLS transport verified (rsa key)'],
  ['netd', 'D: iface rmnet_data0 route updated'],
  ['wpa_supplicant', 'I: wlp0 connected to LabNet (-51 dBm)'],
  ['sepolicy', 'W: avc audit rate-limit active for untrusted_app'],
  ['storaged', 'I: block/mmcblk0 health 98% OK'],
  ['libc', 'E: denied { ptrace } scontext=u:r:untrusted_app'],
  ['ota_verifier', 'I: signature digest cross-checked'],
];

const LV_COLOR: Record<string, string> = { I: '#6ee7b7', D: '#94a3b8', W: '#fcd34d', E: '#fca5a5' };
const POSTURE_TONE: Record<EndpointAuditReport['overallPosture'], 'green' | 'amber' | 'rose'> = {
  hardened: 'green',
  'needs-remediation': 'amber',
  'critical-exposure': 'rose',
};

type LabTab = 'screen' | 'log' | 'adb' | 'snaps' | 'sec';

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
  const [packages, setPackages] = useState(['com.android.settings', 'com.android.browser', 'com.android.files', 'com.vendor.ota']);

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
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [twin, setTwin] = useState<TwinSession | null>(null);
  const [replayNote, setReplayNote] = useState('');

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
  const logRef = useRef<HTMLDivElement>(null);
  const shellRef = useRef<HTMLDivElement>(null);
  const [now, setNow] = useState<Date | null>(null);

  const selectedDevice = useMemo(() => devices.find((d) => d.id === deviceId) ?? null, [devices, deviceId]);
  const selectedFirmware = useMemo(() => firmwares.find((f) => f.id === firmwareId) ?? null, [firmwares, firmwareId]);

  const loadWorkspace = useCallback(async () => {
    const tok = await getAccess();
    setSignedIn(!!tok);
    if (!tok) return;

    const [devRes, fwRes] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
    if (devRes.ok) {
      const dj = (await devRes.json()) as { devices?: DeviceItem[] };
      const list = dj.devices ?? [];
      setDevices(list);
      setDeviceId((cur) => cur || list[0]?.id || '');
    }
    if (fwRes.ok) {
      const fj = (await fwRes.json()) as { firmware?: FirmwareItem[] };
      const list = fj.firmware ?? [];
      setFirmwares(list);
      setFirmwareId((cur) => cur || list[0]?.id || '');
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
    const timer = setInterval(() => setNow(new Date()), 30_000);
    void loadWorkspace();
    return () => clearInterval(timer);
  }, [loadWorkspace]);

  // Boot sequence animation
  useEffect(() => {
    if (power !== 'booting') return;
    if (bootIdx >= BOOT_LINES.length) {
      const t = setTimeout(() => {
        setPower('on');
        const ts = new Date().toTimeString().slice(0, 8);
        setLogs((prev) => [...prev.slice(-290), `${ts} init: I: ${profile.name} (${profile.arch}) boot complete`]);
      }, 450);
      return () => clearTimeout(t);
    }
    const t = setTimeout(() => setBootIdx((i) => i + 1), reduced ? 160 : 520);
    return () => clearTimeout(t);
  }, [power, bootIdx, profile.arch, profile.name, reduced]);

  // Deterministic+live logcat tick when powered on
  useEffect(() => {
    if (power !== 'on' || !logRun) return;
    let tick = 0;
    const t = setInterval(() => {
      tick += 1;
      const [tag, msg] = BENCH_EVENTS[tick % BENCH_EVENTS.length];
      const ts = new Date().toTimeString().slice(0, 8);
      setLogs((prev) => [...prev.slice(-299), `${ts} ${tag}: ${msg}`]);
    }, 1100);
    return () => clearInterval(t);
  }, [power, logRun]);

  // Poll async booting backend twin until ready/failed
  useEffect(() => {
    if (!twin || twin.status !== 'booting') return;
    const iv = setInterval(() => {
      void (async () => {
        const r = await apiFetch(`/v1/emulator/sessions/${encodeURIComponent(twin.id)}`);
        if (!r.ok) return;
        const fresh = (await r.json()) as TwinSession;
        setTwin(fresh);
        if (fresh.status !== 'booting') {
          const ts = new Date().toTimeString().slice(0, 8);
          const bootMsgs = fresh.bootLog.slice(-6).map((b) => `${ts} twin_qemu: I: ${b}`);
          setLogs((prev) => [...prev.slice(-280), ...bootMsgs]);
        }
      })();
    }, 900);
    return () => clearInterval(iv);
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
    setPower('off');
    setApp(null);
    triggerHaptic('tap');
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
        app: string | null;
        packages: string[];
        deviceId?: string | null;
        firmwareId?: string | null;
        secureBoot?: boolean;
        tlsVersion?: string;
        portsRaw?: string;
      };
      const p = PROFILES.find((x) => x.id === st.profile);
      if (p) setProfile(p);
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
    });
    downloadTextFile(`sentinelforge-lab-${profile.id}.json`, JSON.stringify(bundle, null, 2), 'application/json');
    triggerHaptic('success');
  };

  const time = now ? `${String(now.getHours()).padStart(2, '0')}:${String(now.getMinutes()).padStart(2, '0')}` : '--:--';
  const shownLogs = useMemo(() => {
    return logs.filter((l) => {
      if (logLevel !== 'ALL' && !l.includes(` ${logLevel}: `)) return false;
      if (tagFilter && !l.toLowerCase().includes(tagFilter.toLowerCase())) return false;
      return true;
    });
  }, [logs, logLevel, tagFilter]);

  const tabItems: [LabTab, string][] = [
    ['screen', 'Screen & Apps'],
    ['log', `Logcat (${logs.length})`],
    ['adb', 'ADB Shell'],
    ['snaps', `Snapshots (${snaps.length + (twin?.snapshots.length ?? 0)})`],
    ['sec', 'Firmware & Security'],
  ];

  return (
    <Card>
      {/* Target Hardware, Org Device & Uploaded Firmware Bar */}
      <div
        style={{
          display: 'grid',
          gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))',
          gap: 10,
          marginBottom: 14,
          padding: 12,
          borderRadius: 14,
          background: 'rgba(255,255,255,0.025)',
          border: '1px solid rgba(255,255,255,0.08)',
        }}
      >
        <div>
          <div style={{ fontSize: 10, letterSpacing: 1.5, color: '#64748b', marginBottom: 6 }}>BENCH PROFILE</div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
            {PROFILES.map((p) => (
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
              <SessionChip signedIn={signedIn} cta="Sign in to bind org devices, firmware & backend twins" />
              <button className="sf-btn" style={{ padding: '5px 10px', fontSize: 11.5 }} onClick={exportDiagnosticBundle}>
                Export Bundle (.json)
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Mode tabs */}
      <div style={{ display: 'flex', gap: 8, marginBottom: 16, borderBottom: '1px solid rgba(255,255,255,0.08)', paddingBottom: 12, flexWrap: 'wrap', alignItems: 'center' }}>
        {tabItems.map(([k, l]) => (
          <button key={k} className={tab === k ? 'sf-btn sf-btn-accent' : 'sf-btn'} style={{ padding: '7px 14px', fontSize: 13 }} onClick={() => setTab(k)}>
            {l}
          </button>
        ))}
        <span style={{ color: '#64748b', fontSize: 12, marginLeft: 'auto' }}>
          {profile.soc} · {profile.arch} · {profile.android} · {profile.ram}
        </span>
      </div>

      {err && (
        <p style={{ color: '#f87171', fontSize: 13, margin: '0 0 12px', padding: '8px 12px', borderRadius: 8, background: 'rgba(248,113,113,0.08)', border: '1px solid rgba(248,113,113,0.25)' }}>
          {err}
        </p>
      )}

      {tab === 'screen' && (
        <div style={{ display: 'flex', gap: 26, flexWrap: 'wrap', alignItems: 'flex-start' }}>
          {/* phone bezel */}
          <div
            style={{
              width: 300,
              height: 550,
              borderRadius: 34,
              padding: 12,
              background: 'linear-gradient(160deg,#1e293b,#090d16)',
              border: '3px solid #334155',
              boxShadow: '0 30px 60px rgba(0,0,0,0.6)',
              display: 'flex',
              flexDirection: 'column',
            }}
          >
            <div style={{ width: 72, height: 6, borderRadius: 3, background: '#0f172a', margin: '2px auto 10px' }} />
            <div
              style={{
                flex: 1,
                borderRadius: 22,
                overflow: 'hidden',
                display: 'flex',
                flexDirection: 'column',
                background: power === 'on' ? 'radial-gradient(circle at 30% 20%, #164e63, #090d1f)' : '#02040a',
              }}
            >
              {power === 'off' && (
                <button
                  onClick={powerOn}
                  style={{
                    margin: 'auto',
                    width: 68,
                    height: 68,
                    borderRadius: '50%',
                    border: '2px solid #22d3ee',
                    background: 'rgba(34,211,238,0.08)',
                    color: '#22d3ee',
                    fontWeight: 700,
                    cursor: 'pointer',
                    letterSpacing: 1,
                  }}
                >
                  POWER
                </button>
              )}
              {power === 'booting' && (
                <div style={{ margin: 'auto 24px', fontSize: 12, fontFamily: 'monospace' }}>
                  <div style={{ color: '#22d3ee', marginBottom: 10, letterSpacing: 3 }}>SENTINELFORGE</div>
                  {BOOT_LINES.slice(0, bootIdx).map((l) => (
                    <div key={l} style={{ color: '#64748b', marginBottom: 3 }}>
                      {l}
                    </div>
                  ))}
                  <div style={{ height: 4, borderRadius: 2, background: 'rgba(255,255,255,0.1)', marginTop: 12 }}>
                    <div style={{ height: '100%', width: `${(bootIdx / BOOT_LINES.length) * 100}%`, borderRadius: 2, background: 'linear-gradient(90deg,#22d3ee,#a855f7)', transition: 'width .4s' }} />
                  </div>
                </div>
              )}
              {power === 'on' && (
                <>
                  <div style={{ display: 'flex', justifyContent: 'space-between', padding: '10px 18px 4px', fontSize: 11, color: '#cbd5e1' }}>
                    <span>{time}</span>
                    <span>{twin ? `TWIN:${twin.status.toUpperCase()}` : 'BENCH · TLS'}</span>
                  </div>
                  <AnimatePresence mode="wait">
                    {app === null ? (
                      <motion.div
                        key="home"
                        initial={reduced ? false : { opacity: 0 }}
                        animate={{ opacity: 1 }}
                        exit={reduced ? undefined : { opacity: 0 }}
                        style={{ display: 'grid', gridTemplateColumns: 'repeat(4, 1fr)', gap: 14, padding: 20 }}
                      >
                        {[
                          ['Settings', '⚙', '#38bdf8'],
                          ['Updater', '◉', '#a855f7'],
                          ['Files', '▤', '#f59e0b'],
                          ['Terminal', '❯', '#34d399'],
                        ].map(([label, glyph, color]) => (
                          <button key={label} onClick={() => setApp(label)} style={{ background: 'none', border: 'none', cursor: 'pointer', color: '#e2e8f0', fontSize: 10 }}>
                            <span
                              style={{
                                display: 'flex',
                                alignItems: 'center',
                                justifyContent: 'center',
                                width: 46,
                                height: 46,
                                margin: '0 auto 5px',
                                borderRadius: 13,
                                background: `${color}22`,
                                border: `1px solid ${color}55`,
                                color,
                                fontSize: 20,
                              }}
                            >
                              {glyph}
                            </span>
                            {label}
                          </button>
                        ))}
                      </motion.div>
                    ) : (
                      <motion.div
                        key={app}
                        initial={reduced ? false : { opacity: 0, x: 24 }}
                        animate={{ opacity: 1, x: 0 }}
                        exit={reduced ? undefined : { opacity: 0 }}
                        style={{ padding: 16, fontSize: 12, color: '#cbd5e1', flex: 1, overflowY: 'auto' }}
                      >
                        <button onClick={() => setApp(null)} style={{ background: 'none', border: 'none', color: '#22d3ee', cursor: 'pointer', fontSize: 13, marginBottom: 10 }}>
                          ‹ Home
                        </button>
                        {app === 'Settings' && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                            {[
                              ['Model', profile.name],
                              ['Android', profile.android],
                              ['SoC / Arch', `${profile.soc} (${profile.arch})`],
                              ['Verified Boot', secureBoot ? 'enforced (green)' : 'unlocked (orange)'],
                              ['Min TLS', tlsVersion || 'unspecified'],
                              ['Org Device', selectedDevice ? selectedDevice.name : 'unbound'],
                              ['Twin Session', twin ? twin.id : 'not bridged'],
                            ].map(([k, v]) => (
                              <div key={k} style={{ display: 'flex', justifyContent: 'space-between', gap: 8, borderBottom: '1px solid rgba(255,255,255,0.07)', paddingBottom: 6 }}>
                                <span style={{ color: '#64748b' }}>{k}</span>
                                <span style={{ textAlign: 'right' }}>{v}</span>
                              </div>
                            ))}
                          </div>
                        )}
                        {app === 'Updater' && (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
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
                            <button className="sf-btn sf-btn-accent" style={{ fontSize: 12 }} onClick={() => setTab('sec')}>
                              Open Firmware & Security Audit →
                            </button>
                          </div>
                        )}
                        {app === 'Files' && (
                          <div style={{ fontFamily: 'monospace', fontSize: 11.5, lineHeight: 1.65 }}>
                            <div>/system — bin etc lib priv-app ({packages.length} pkgs)</div>
                            <div>
                              /vendor/firmware — {selectedFirmware ? `${selectedFirmware.version} (${humanBytes(selectedFirmware.bytes)})` : 'none attached'}
                            </div>
                            <div>/proc/sha256 — {selectedFirmware ? selectedFirmware.sha256.slice(0, 18) + '…' : '—'}</div>
                          </div>
                        )}
                        {app === 'Terminal' && (
                          <div style={{ fontFamily: 'monospace', lineHeight: 1.6 }}>
                            <div>shell@{profile.id} $ ready</div>
                            <button className="sf-btn sf-btn-accent" style={{ marginTop: 10, fontSize: 12 }} onClick={() => setTab('adb')}>
                              Open Interactive ADB Shell →
                            </button>
                          </div>
                        )}
                      </motion.div>
                    )}
                  </AnimatePresence>
                </>
              )}
            </div>
          </div>

          {/* side controls + live Twin & Diagnostics summary */}
          <div style={{ flex: '1 1 300px', display: 'flex', flexDirection: 'column', gap: 14 }}>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
              <Badge tone={power === 'on' ? 'green' : power === 'booting' ? 'amber' : 'gray'}>{power.toUpperCase()}</Badge>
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

            <p style={{ color: '#94a3b8', fontSize: 13, lineHeight: 1.6, margin: 0 }}>
              Bind a real attested org device and uploaded firmware binary, drive ADB commands into a live QEMU-backed Digital Twin, verify deterministic snapshot replay, and audit endpoint attack surfaces before flashing hardware.
            </p>

            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              <button className="sf-btn sf-btn-accent" disabled={busy === 'twin'} onClick={() => void linkTwin()}>
                {busy === 'twin' ? 'Bridging…' : selectedFirmware ? `Boot Backend Twin (${profile.arch} + firmware)` : `Bridge Backend Twin (${profile.arch})`}
              </button>
              <button className="sf-btn" disabled={busy === 'sec'} onClick={() => void runBenchPentest()}>
                {busy === 'sec' ? 'Auditing…' : 'Run Endpoint Audit'}
              </button>
            </div>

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
      )}

      {tab === 'log' && (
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
      )}

      {tab === 'adb' && (
        <div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
            {['getprop', 'pm list packages', 'verify-ota', 'scan-ports', 'dumpsys net', 'sepolicy', 'crash watchdog-test'].map((preset) => (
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
              placeholder="adb: help | getprop | verify-ota | scan-ports | pm list packages | install com.pkg | crash <reason>"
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
      )}

      {tab === 'snaps' && (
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
      )}

      {tab === 'sec' && (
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
      )}
    </Card>
  );
}
