'use client';
import { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { apiFetch, getAccess } from './lib/auth';
import { AttestField, SessionChip } from './components/Gate';
import { Badge, Empty, glassGlow } from './components/ui';
import ProcessBanner from './components/ProcessBanner';
import CveVerifyPanel from './components/CveVerifyPanel';
import ManualCommandPanel from './components/ManualCommandPanel';
import MultiPageWorkspace from './components/MultiPageWorkspace';

// Emulator console (spec §6): live boot console, snapshot + step-by-step replay,
// crash list with repro bundles. Identity comes from the memory token (silent
// refresh); attestation id persists locally. Same API + gates, cinematic skin.

type Session = {
  id: string;
  arch: string;
  memoryMb: number;
  backend: string;
  status: string;
  bootDeadline?: string;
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

const STATUS_COLOR: Record<string, string> = { ready: '#34d399', crashed: '#f43f5e', stopped: '#64748b', booting: '#f59e0b', failed: '#ef4444' };

export default function EmulatorPanel() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [session, setSession] = useState<Session | null>(null);
  const [arch, setArch] = useState('arm');
  const [devices, setDevices] = useState<{ id: string; name: string; transport: string }[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [firmwares, setFirmwares] = useState<{ id: string; version: string; bytes: number; sha256: string; deviceId?: string | null }[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [input, setInput] = useState('');
  const [customPayload, setCustomPayload] = useState('');
  const [replayOut, setReplayOut] = useState('');
  const [fuzzAnomalies, setFuzzAnomalies] = useState<{ vector: string; payload: string; severity: string; registerHint: string; crashId: string; summary: string }[]>([]);
  const [fuzzCves, setFuzzCves] = useState<{ cveId: string; cwe: string; matchKind: string; confirmedZeroDay: boolean }[]>([]);
  const [fwTelemetry, setFwTelemetry] = useState<{
    version: string;
    elfValid: boolean;
    machine: string | null;
    pie: boolean | null;
    nxStack: boolean | null;
    relro: boolean | null;
    overallEntropy: number;
    sinksMatched: number;
    unsanitizedTaintPaths: number;
    exploitableConstraints: number;
    secretsFound: number;
  } | null>(null);
  const [huntBanner, setHuntBanner] = useState('');
  const [fuzzBusy, setFuzzBusy] = useState(false);
  const [origin, setOrigin] = useState(''); // finding id when the replay was deep-linked
  const [gone, setGone] = useState(''); // the remembered twin id the API no longer has
  const [err, setErr] = useState('');
  const consoleRef = useRef<HTMLPreElement>(null);
  const aliveRef = useRef(true);
  const bootAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
      bootAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    // Deep-links: the attack sim and the finding evidence page both hand us a
    // session id; a finding additionally carries a SNAPSHOT to replay. The
    // query string is read from window (not useSearchParams) so this page keeps
    // rendering without a Suspense boundary around it. Round 33: the evidence
    // page shipped a link that used to land here and do nothing.
    (async () => {
      const tok = await getAccess();
      setSignedIn(!!tok);
      const qs = new URLSearchParams(window.location.search);
      const snap = qs.get('snapshot');
      const fromFinding = qs.get('finding');
      if (fromFinding) setOrigin(fromFinding);
      const qsSession = qs.get('session');
      if (qsSession) localStorage.setItem('sf_last_session', qsSession);
      const last = qsSession || localStorage.getItem('sf_last_session');
      if (!tok) return;
      // Image picker: what the twin can boot. `?firmware=` preselects one, so
      // the intake panel can hand off to a twin already standing for that image.
      try {
        const [dr, fr] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
        if (dr.ok) {
          const dj = (await dr.json()) as { devices?: { id: string; name: string; transport: string }[] };
          const dList = dj.devices ?? [];
          setDevices(dList);
          const qDev = qs.get('deviceId');
          setDeviceId((qDev && dList.some((x) => x.id === qDev) ? qDev : dList[0]?.id) ?? '');
        }
        if (fr.ok) {
          const fj = (await fr.json()) as { firmware?: { id: string; version: string; bytes: number; sha256: string; deviceId?: string | null }[] };
          const list = fj.firmware ?? [];
          setFirmwares(list);
          setFirmwareId(qs.get('firmware') ?? list[0]?.id ?? '');
        }
      } catch {
        /* no intake yet — the twin still boots with no image */
      }
      if (!last) {
        if (snap) {
          setReplayOut(
            `Snapshot ${snap} belongs to a twin this browser hasn't opened — open the session that captured it, then replay.`
          );
        }
        return;
      }
      // A twin lives in the API's memory only, so restarting the API (or any
      // session expiry) turns the id we remembered into a 404. Forgetting it and
      // saying so beats the old behaviour: the panel rendered neither a session
      // nor an empty state, and every reload re-fetched the dead id.
      const forget = () => {
        localStorage.removeItem('sf_last_session');
        setGone(last);
      };
      try {
        const r = await apiFetch(`/v1/emulator/sessions/${last}`, { method: 'GET' });
        // Only a real 404 proves the twin is gone. A 401/5xx or an unreachable
        // API leaves the pointer alone so a later reload can still reopen it.
        if (r.status === 404) {
          forget();
          return;
        }
        if (!r.ok) {
          setErr(`Couldn't reopen twin ${last} (HTTP ${r.status}).`);
          return;
        }
        const j = await r.json();
        if (!j?.id) {
          forget();
          return;
        }
        setSession(j);
        if (!snap) return;
        const owned = ((j.snapshots ?? []) as { id: string }[]).some((s) => s.id === snap);
        if (!owned) {
          setReplayOut(`Snapshot ${snap} is not in session ${j.id} — it lives in the twin that captured it.`);
          return;
        }
        const rr = await apiFetch(`/v1/emulator/sessions/${j.id}/replay`, {
          method: 'POST',
          headers: { 'x-attestation-id': localStorage.getItem('sf_att') ?? '' },
          body: JSON.stringify({ snapshotId: snap }),
        });
        const out = (await rr.json().catch(() => ({}))) as { match?: boolean; detail?: string; error?: string };
        if (!rr.ok) {
          setReplayOut(`Replay refused (HTTP ${rr.status}) — ${out.error ?? 'attestation required'}`);
        } else {
          setReplayOut(`${snap}: ${out.match ? 'MATCH ✓' : 'DIVERGED ✗'} — ${out.detail ?? ''}`);
        }
      } catch {
        /* API unreachable — keep the pointer and try again on the next load */
        setErr(`Couldn't reach the API to reopen twin ${last}.`);
      }
    })();
  }, []);
  useEffect(() => {
    consoleRef.current?.scrollTo({ top: 99999 });
  }, [session?.bootLog.length]);

  const save = () => {
    localStorage.setItem('sf_att', att);
  };
  const call = async (path: string, method: string, body?: unknown, gated = false) => {
    setErr('');
    if (!gated && signedIn === false) throw new Error('Sign in at /login first.');
    const tok = await getAccess();
    if (!tok) {
      setSignedIn(false);
      throw new Error('No session — sign in at /login first.');
    }
    setSignedIn(true);
    const attId = att || localStorage.getItem('sf_att') || '';
    const headers: Record<string, string> = {};
    if (gated) {
      if (!attId) throw new Error('Attestation required — register the device at /devices first.');
      headers['x-attestation-id'] = attId;
    }
    const r = await apiFetch(path, { method, headers, body: body ? JSON.stringify(body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) {
      setSignedIn(false);
      throw new Error('Session expired — sign in at /login, then retry.');
    }
    if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
    return j;
  };

  const boot = async () => {
    bootAbortRef.current?.abort();
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    bootAbortRef.current = ctrl;
    try {
      save();
      const s = (await call(
        '/v1/emulator/sessions',
        'POST',
        { arch, memoryMb: 256, ...(firmwareId ? { firmwareId } : {}), ...(deviceId ? { deviceId } : {}) },
        true
      )) as Session;
      if (!aliveRef.current) return;
      if (s?.id) localStorage.setItem('sf_last_session', s.id);
      setGone('');
      setSession(s);
      if (s?.status === 'booting') {
        const until = s.bootDeadline ? Date.parse(s.bootDeadline) + 2000 : Date.now() + 20_000;
        for (let i = 0; i < 240 && Date.now() < until; i++) {
          await new Promise((r) => setTimeout(r, 500));
          if (!aliveRef.current || ctrl?.signal.aborted) return;
          try {
            const fresh = (await call(`/v1/emulator/sessions/${s.id}`, 'GET')) as Session;
            if (!aliveRef.current || ctrl?.signal.aborted) return;
            setSession(fresh);
            if (fresh.status !== 'booting') break;
          } catch {
            break;
          }
        }
      }
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const refresh = async () => {
    try {
      if (session) {
        const next = await call(`/v1/emulator/sessions/${session.id}`, 'GET');
        if (aliveRef.current) setSession(next);
      }
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const send = async () => {
    if (!session || !input) return;
    try {
      const next = await call(`/v1/emulator/sessions/${session.id}/input`, 'POST', { input }, true);
      if (aliveRef.current) {
        setSession(next);
        setInput('');
      }
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const awaitRefresh = async <T,>(p: Promise<T>): Promise<Session> => {
    await p;
    return (await call(`/v1/emulator/sessions/${session!.id}`, 'GET')) as Session;
  };
  const snap = async () => {
    if (!session) return;
    try {
      const next = await awaitRefresh(call(`/v1/emulator/sessions/${session.id}/snapshots`, 'POST', {}));
      if (aliveRef.current) setSession(next);
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const replay = async (snapshotId: string) => {
    if (!session) return;
    try {
      const r = (await call(`/v1/emulator/sessions/${session.id}/replay`, 'POST', { snapshotId })) as { match: boolean; detail: string };
      if (aliveRef.current) setReplayOut(`${snapshotId}: ${r.match ? 'MATCH ✓' : 'DIVERGED ✗'} — ${r.detail}`);
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    }
  };
  const fuzzZeroDay = async (vector: 'all' | 'stack-overflow' | 'format-string' | 'heap-uaf' | 'auth-bypass', custom?: string) => {
    if (!session) return;
    setFuzzBusy(true);
    try {
      const out = (await call(
        `/v1/emulator/sessions/${session.id}/fuzz-zero-day`,
        'POST',
        { vector, ...(custom?.trim() ? { customPayload: custom.trim() } : {}) },
        true,
      )) as { anomalies?: typeof fuzzAnomalies; firmwareTelemetry?: typeof fwTelemetry; cvesConfirmed?: typeof fuzzCves };
      if (!aliveRef.current) return;
      setFuzzAnomalies(out.anomalies ?? []);
      setFwTelemetry(out.firmwareTelemetry ?? null);
      setFuzzCves(out.cvesConfirmed ?? []);
      await refresh();
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    } finally {
      if (aliveRef.current) setFuzzBusy(false);
    }
  };
  const escalateZeroDayHunt = async () => {
    if (!deviceId) {
      setErr('Select a target device above first to run Zero-Day Hunt.');
      return;
    }
    setFuzzBusy(true);
    try {
      const out = (await call(
        '/v1/ops/zero-day/hunt',
        'POST',
        { deviceId, ...(firmwareId ? { firmwareId } : {}), persistFindings: true },
        true,
      )) as { riskScore: number; persistedFindingsCount: number; candidates: { title: string }[] };
      if (aliveRef.current) {
        setHuntBanner(`Zero-Day Hunter found ${out.candidates.length} vector(s) (Risk ${out.riskScore}/100 · ${out.persistedFindingsCount} new finding(s) logged to Dashboard).`);
      }
    } catch (e) {
      if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
    } finally {
      if (aliveRef.current) setFuzzBusy(false);
    }
  };

  return (
    <>
      <ProcessBanner
        moduleTag="DIGITAL TWIN · QEMU + FUZZ HARNESS"
        title="Architecture Emulation, Snapshots & Binary Boundary Fuzzing"
        summary="Provisions an org-scoped QEMU/Twin console matched to your selected device and firmware ELF, captures hash-verified baseline snapshots, injects custom TLV/format/IPC boundary probes, and verifies crashes deterministically."
        engines={['QEMU Twin', 'ELF Hardening', 'Symbolic Bounds', 'Crash Replay']}
        steps={[
          { label: 'Attach Binary', detail: 'Loads the firmware image associated with the device and auto-detects target ISA.' },
          { label: 'Baseline Snapshot', detail: 'Records clean state hashes and execution traces before feeding boundary inputs.' },
          { label: 'Zero-Day Fuzz', detail: 'Runs TLV stack, format-string, IPC heap UAF, auth-bypass, or custom operator probes.' },
          { label: 'CWE + CVE Link', detail: 'Correlates triggered traps with ELF PIE/NX/RELRO checks and online CVE status.' },
        ]}
      />
      <motion.section
        initial={false}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.7, ease: [0.22, 1, 0.36, 1] }}
        className="sf-glass"
        onPointerMove={glassGlow}
        style={{ borderRadius: 20, padding: 24, marginTop: 12 }}
      >
      <MultiPageWorkspace
        label="Digital twin emulator workspace pages"
        pages={[
          {
            id: 'console',
            label: 'Boot & Twin Console',
            category: 'Runtime',
            tone: session?.status === 'crashed' ? 'rose' : session ? 'green' : 'cyan',
            badge: session ? session.status.toUpperCase() : 'STANDBY',
            summary: 'Provision QEMU digital twins matched to firmware ELF headers, send live commands, and inject preset payloads.',
            kpis: session
              ? [
                  { label: 'ISA', value: session.arch, tone: 'cyan' },
                  { label: 'Snapshots', value: session.snapshots.length, tone: 'violet' },
                  { label: 'Crashes', value: session.crashes.length, tone: session.crashes.length ? 'rose' : 'green' },
                ]
              : undefined,
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  <SessionChip signedIn={signedIn} cta="Sign in to boot twins" />
                  <AttestField att={att} onChange={setAtt} />
                  <select
                    className="sf-input"
                    value={deviceId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setDeviceId(id);
                      const matchedFw = firmwares.find((f) => f.deviceId === id)?.id;
                      if (matchedFw) setFirmwareId(matchedFw);
                    }}
                    aria-label="target device"
                    style={{ maxWidth: 220 }}
                  >
                    <option value="">{devices.length ? 'Select target device…' : 'No org devices yet'}</option>
                    {devices.map((d) => (
                      <option key={d.id} value={d.id}>{d.name} ({d.transport})</option>
                    ))}
                  </select>
                  <select className="sf-input" value={arch} onChange={(e) => setArch(e.target.value)}>
                    {['arm', 'aarch64', 'mips', 'mipsel', 'x86', 'x86_64', 'riscv64'].map((a) => (
                      <option key={a} value={a}>{a}</option>
                    ))}
                  </select>
                  <select
                    className="sf-input"
                    value={firmwareId}
                    onChange={(e) => setFirmwareId(e.target.value)}
                    aria-label="firmware image"
                    style={{ maxWidth: 260 }}
                    title="Twin boots the selected uploaded image; the ELF header overrides the arch box"
                  >
                    <option value="">No image (dry-run)</option>
                    {firmwares.map((f) => (
                      <option key={f.id} value={f.id}>
                        {f.version} · {Math.max(1, Math.round(f.bytes / 1024))}KB · {f.sha256.slice(0, 6)}
                      </option>
                    ))}
                  </select>
                  <button className="sf-btn sf-btn-accent" onClick={boot} disabled={signedIn !== true} title={signedIn !== true ? 'Sign in first — every twin is attributed to a named operator' : undefined}>
                    Boot twin
                  </button>
                  <button className="sf-btn" onClick={refresh} disabled={!session}>Refresh</button>
                  {deviceId && (
                    <>
                      <a className="sf-btn" href={`/attacks?deviceId=${encodeURIComponent(deviceId)}`} style={{ fontSize: 12 }}>Attack Sim →</a>
                      <a className="sf-btn" href={`/lab?deviceId=${encodeURIComponent(deviceId)}`} style={{ fontSize: 12 }}>Device Lab →</a>
                      <a className="sf-btn" href={`/reports?deviceId=${encodeURIComponent(deviceId)}`} style={{ fontSize: 12 }}>Device Report →</a>
                    </>
                  )}
                </div>
                {err && <p role="alert" style={{ color: '#f87171', fontSize: 13 }}>{err}</p>}
                {!session && signedIn === false && (
                  <Empty
                    title="Session required — the twin console is auth-gated"
                    hint="Sign in at /login, register a device at /devices for an attestation id, then boot. Every twin is attributed to a named operator."
                  />
                )}
                {!session && signedIn === null && <Empty title="Waking the console…" hint="Checking for a live session." />}
                {!session && signedIn === true && (
                  <Empty
                    title={gone ? 'That twin is gone' : err ? "Couldn't reopen the twin" : 'No twin open'}
                    hint={
                      gone
                        ? `Twin ${gone} no longer exists — the API keeps sessions in memory, so restarting it ends them. Boot a fresh twin to continue.`
                        : err
                          ? "The twin is still remembered, so a reload retries it once the API is healthy — or boot a fresh twin."
                          : 'Boot a twin to get a live console, snapshots and crash repros.'
                    }
                  />
                )}
                {session && (
                  <>
                    <p style={{ color: '#94a3b8', fontSize: 13, margin: 0 }}>
                      <code style={{ color: '#a5f3fc' }}>{session.id}</code> · {session.arch} · {session.memoryMb}MB · {session.backend} · status:{' '}
                      {session.image && (
                        <span style={{ color: '#a5f3fc' }}>
                          {' '}
                          · image {session.image.version} · {session.image.sha256.slice(0, 8)}…
                          {session.image.elf ? ` (${session.image.elf.machine} ${session.image.elf.bits}-bit)` : ''}
                        </span>
                      )}
                      <b style={{ color: STATUS_COLOR[session.status] ?? '#e2e8f0' }}>{session.status.toUpperCase()}</b>
                    </p>
                    <div className="uv-term">
                      <div className="uv-term-bar">
                        <span className="uv-dot uv-dot-r" /><span className="uv-dot uv-dot-y" /><span className="uv-dot uv-dot-g" />
                        <span style={{ marginLeft: 6 }}>TWIN — {session.arch} · {session.backend.toUpperCase()}</span>
                      </div>
                      <pre ref={consoleRef} className="sf-console">{(session.bootLog ?? []).join('\n')}</pre>
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <input className="sf-input" placeholder="console input — Enter to send" value={input} onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => e.key === 'Enter' && void send()} style={{ flex: '1 1 240px' }} />
                      <button className="sf-btn" onClick={send} disabled={signedIn !== true}>Send</button>
                      <button className="sf-btn" onClick={snap} disabled={signedIn !== true}>Snapshot</button>
                    </div>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      <span style={{ fontSize: 10.5, color: '#64748b', letterSpacing: 1 }}>PROBE PRESETS:</span>
                      {[
                        ['%x.%x.%x.%n', 'Fmt Leak'],
                        ['A'.repeat(64) + '\\xef\\xbe\\xad\\xde', 'Stack Overflow'],
                        ['GATT_WRITE_UNAUTH:0x001c=01', 'BLE Pre-Pair'],
                        ['nvram_set(; /bin/sh -i)', 'Shell Inject'],
                      ].map(([payload, label]) => (
                        <button
                          key={label}
                          type="button"
                          className="sf-btn"
                          disabled={signedIn !== true}
                          style={{ padding: '3px 8px', fontSize: 10.5 }}
                          onClick={() => setInput(payload)}
                        >
                          {label}
                        </button>
                      ))}
                    </div>
                  </>
                )}
              </div>
            ),
          },
          {
            id: 'fuzzer',
            label: 'Zero-Day Fuzzer & Binary',
            category: 'Fuzzing',
            tone: fuzzAnomalies.length > 0 ? 'rose' : 'amber',
            badge: fuzzAnomalies.length || undefined,
            summary: 'Boundary fuzzer vectors, custom probes, ELF hardening metrics, and crash dossier export.',
            render: () =>
              !session ? (
                <Empty title="Boot a twin on Page 01 first" hint="Zero-Day Boundary Fuzzing attaches to an active QEMU twin session." />
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                  <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 12, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                    <span style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.5, color: '#fda4af' }}>⚡ ZERO-DAY FUZZER</span>
                    {(
                      [
                        ['all', 'Fuzz All Vectors'],
                        ['stack-overflow', 'Stack TLV'],
                        ['format-string', 'Fmt String'],
                        ['heap-uaf', 'Heap UAF'],
                        ['auth-bypass', 'Auth Bypass'],
                      ] as const
                    ).map(([vec, label]) => (
                      <button
                        key={vec}
                        type="button"
                        className="sf-btn"
                        disabled={fuzzBusy}
                        style={{ padding: '4px 10px', fontSize: 11.5 }}
                        onClick={() => void fuzzZeroDay(vec)}
                      >
                        {label}
                      </button>
                    ))}
                    {fuzzAnomalies.length > 0 && (
                      <button
                        type="button"
                        className="sf-btn"
                        style={{ padding: '4px 10px', fontSize: 11.5 }}
                        onClick={() => {
                          const payload = { sessionId: session.id, arch: session.arch, anomalies: fuzzAnomalies, crashes: session.crashes };
                          const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
                          const url = URL.createObjectURL(blob);
                          const a = document.createElement('a');
                          a.href = url;
                          a.download = `emu-zeroday-${session.id}.json`;
                          a.click();
                          window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                        }}
                      >
                        Export Crash Dossier
                      </button>
                    )}
                    <button
                      type="button"
                      className="sf-btn sf-btn-accent"
                      disabled={fuzzBusy || !deviceId}
                      style={{ marginLeft: 'auto', padding: '5px 12px', fontSize: 11.5 }}
                      onClick={() => void escalateZeroDayHunt()}
                    >
                      {fuzzBusy ? 'Scanning…' : 'Promote to Zero-Day Hunter →'}
                    </button>
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                    <input
                      className="sf-input"
                      placeholder="Custom zero-day boundary fuzz input (e.g. IPC_MSG LEN=9999)"
                      value={customPayload}
                      onChange={(e) => setCustomPayload(e.target.value)}
                      style={{ flex: '1 1 260px', fontSize: 12 }}
                    />
                    <button
                      type="button"
                      className="sf-btn"
                      disabled={fuzzBusy || !customPayload.trim()}
                      style={{ fontSize: 11.5 }}
                      onClick={() => void fuzzZeroDay('stack-overflow', customPayload)}
                    >
                      Inject Custom Probe
                    </button>
                  </div>
                  {fuzzCves.length > 0 && (
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      <span style={{ fontSize: 11, color: '#94a3b8' }}>CVE / CWE Confirmations:</span>
                      {fuzzCves.map((c) => (
                        <Badge key={c.cveId} tone="cyan">{c.cveId} ({c.cwe})</Badge>
                      ))}
                    </div>
                  )}
                  {fwTelemetry && (
                    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 12, display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                      <strong style={{ color: '#67e8f9', fontSize: 11.5 }}>ATTACHED IMAGE v{fwTelemetry.version}</strong>
                      <Badge tone={fwTelemetry.pie ? 'green' : 'rose'}>PIE: {fwTelemetry.pie === null ? 'N/A' : fwTelemetry.pie ? 'ON' : 'OFF'}</Badge>
                      <Badge tone={fwTelemetry.nxStack ? 'green' : 'rose'}>NX: {fwTelemetry.nxStack === null ? 'N/A' : fwTelemetry.nxStack ? 'ON' : 'OFF'}</Badge>
                      <Badge tone={fwTelemetry.relro ? 'green' : 'amber'}>RELRO: {fwTelemetry.relro === null ? 'N/A' : fwTelemetry.relro ? 'FULL' : 'OFF'}</Badge>
                      <Badge tone="cyan">Entropy {fwTelemetry.overallEntropy}/8.0</Badge>
                      <Badge tone={fwTelemetry.sinksMatched > 0 ? 'rose' : 'gray'}>Sinks {fwTelemetry.sinksMatched}</Badge>
                      <Badge tone={fwTelemetry.unsanitizedTaintPaths > 0 ? 'rose' : 'gray'}>Unsanitized Taint {fwTelemetry.unsanitizedTaintPaths}</Badge>
                      <Badge tone={fwTelemetry.exploitableConstraints > 0 ? 'rose' : 'gray'}>Symbolic Hits {fwTelemetry.exploitableConstraints}</Badge>
                    </div>
                  )}
                  {huntBanner && (
                    <p style={{ color: '#6ee7b7', fontSize: 12.5, margin: 0 }}>
                      {huntBanner}{' '}
                      <a href="/dashboard" style={{ color: '#67e8f9' }}>Inspect Findings →</a>
                    </p>
                  )}
                  {fuzzAnomalies.length > 0 && (
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 8 }}>
                      {fuzzAnomalies.map((a) => (
                        <div key={a.crashId} className="sf-hw-card" style={{ borderColor: 'rgba(244,63,94,0.38)' }}>
                          <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                            <Badge tone={a.severity === 'critical' ? 'rose' : 'amber'}>{a.severity.toUpperCase()}</Badge>
                            <strong style={{ color: '#f8fafc', fontSize: 12 }}>{a.vector}</strong>
                            <code style={{ marginLeft: 'auto', fontSize: 10.5, color: '#fda4af' }}>{a.crashId}</code>
                          </div>
                          <div style={{ fontSize: 11.5, color: '#cbd5e1' }}>{a.summary}</div>
                          <code style={{ fontSize: 10.5, color: '#a5f3fc' }}>{a.registerHint}</code>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ),
          },
          {
            id: 'snapshots',
            label: 'Snapshots & Crashes',
            category: 'Forensics',
            tone: session?.crashes.length ? 'rose' : 'cyan',
            badge: session ? session.snapshots.length + session.crashes.length : 0,
            summary: 'Deterministic state snapshots, hash-verified trace replays, and captured trap crash records.',
            render: () =>
              !session ? (
                <Empty title="No active twin session" hint="Boot a twin on Page 01 to inspect baseline snapshots and crash repros." />
              ) : (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 16 }}>
                  <div>
                    <h3 style={{ fontSize: 13, letterSpacing: 2, color: '#22d3ee', marginTop: 0 }}>SNAPSHOTS ({session.snapshots.length})</h3>
                    <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {session.snapshots.map((s) => (
                        <li key={s.id} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: '9px 12px', fontSize: 13 }}>
                          <code style={{ color: '#a5f3fc' }}>{s.id}</code> · {s.inputTrace.length} steps · <code>{s.stateHash.slice(0, 12)}…</code>
                          {s.note ? <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 2 }}>{s.note}</div> : null}
                          <div><button className="sf-btn" style={{ marginTop: 6, padding: '5px 12px', fontSize: 12 }} onClick={() => void replay(s.id)}>Replay steps</button></div>
                        </li>
                      ))}
                      {session.snapshots.length === 0 && <li style={{ color: '#64748b', fontSize: 13 }}>No snapshots yet — capture a baseline before fuzzing.</li>}
                    </ul>
                    {replayOut && (
                      <p
                        style={{
                          fontSize: 13,
                          color: replayOut.includes('MATCH') ? '#6ee7b7' : replayOut.includes('DIVERGED') ? '#fca5a5' : '#fcd34d',
                        }}
                      >
                        {replayOut}
                        {origin && (
                          <>
                            {' · '}
                            <a href={`/findings/${origin}`} style={{ color: '#a5f3fc' }}>
                              back to the finding
                            </a>
                          </>
                        )}
                      </p>
                    )}
                  </div>
                  <div>
                    <h3 style={{ fontSize: 13, letterSpacing: 2, color: '#f43f5e', marginTop: 0 }}>CRASHES ({session.crashes.length})</h3>
                    <ul style={{ listStyle: 'none', padding: 0, margin: 0, display: 'flex', flexDirection: 'column', gap: 8 }}>
                      {session.crashes.map((c) => (
                        <li key={c.id} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: '9px 12px', fontSize: 13, borderColor: 'rgba(244,63,94,0.3)' }}>
                          <code style={{ color: '#fca5a5' }}>{c.id}</code> · {c.reason}
                          <div style={{ color: '#94a3b8', fontSize: 12, marginTop: 2 }}>repro: snapshot <code>{c.snapshotId}</code> + {c.inputTrace.length} inputs</div>
                        </li>
                      ))}
                      {session.crashes.length === 0 && <li style={{ color: '#64748b', fontSize: 13 }}>Clean boot. Feed it hostile input.</li>}
                    </ul>
                  </div>
                </div>
              ),
          },
          {
            id: 'verify',
            label: 'CVE Lookup & Twin CLI',
            category: 'Verification',
            tone: 'violet',
            badge: fuzzCves.length || undefined,
            summary: 'Online NVD/CIRCL CVE & zero-day CWE verifier plus manual shell scripts to control QEMU twins.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <CveVerifyPanel
                  suggestedCves={fuzzCves}
                  title="VERIFY TWIN CRASH CVE / ZERO-DAY CLASS ONLINE"
                />
                <ManualCommandPanel compact moduleKey="emulator" />
              </div>
            ),
          },
        ]}
      />
    </motion.section>
    </>
  );
}
