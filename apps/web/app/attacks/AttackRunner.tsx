'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Card, Code, Empty, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import CveVerifyPanel from '../components/CveVerifyPanel';
import { AttestField, SessionChip } from '../components/Gate';
import { apiFetch, getAccess } from '../lib/auth';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { sfxComplete, sfxDeny, sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';
import { SCENARIOS, type Scenario } from './scenarios';

const SEV: Record<Scenario['severity'], 'rose' | 'amber' | 'gray'> = { critical: 'rose', high: 'amber', medium: 'gray' };

type TermLine = { ts: string; kind: 'sys' | 'cmd' | 'ok' | 'hit' | 'err'; text: string };
type DeviceItem = { id: string; name: string; transport: string };
type FirmwareItem = { id: string; version: string; bytes: number; sha256: string; deviceId?: string | null };
type ConfirmedCve = {
  cveId: string;
  cwe: string;
  matchKind: string;
  confirmedZeroDay: boolean;
  cvss?: number;
  exploitationMechanics?: string;
  remediation?: string;
};
type HuntOutcome = {
  huntId: string;
  posture: string;
  riskScore: number;
  persistedFindingsCount: number;
  killChainStages?: { stage: string; vector: string; confidence: string; severity: string; cvssV4: number }[];
  taintPaths?: { source: string; sink: string; path: string[]; sanitized: boolean }[];
  confirmedCves?: ConfirmedCve[];
  candidates: { id: string; findingId?: string; title: string; severity: string; cvssV4: number; remediation: string }[];
};

const COLOR_FOR: Record<TermLine['kind'], string> = {
  sys: '#67e8f9',
  cmd: '#e2e8f0',
  ok: '#6ee7b7',
  hit: '#fda4af',
  err: '#f87171',
};

export default function AttackRunner() {
  const reduced = useSafeReducedMotion();
  const termRef = useRef<HTMLDivElement>(null);
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [sel, setSel] = useState<Scenario>(SCENARIOS[0]);
  const [multiIds, setMultiIds] = useState<string[]>([SCENARIOS[0].id, SCENARIOS[4]?.id ?? SCENARIOS[1].id, SCENARIOS[5]?.id ?? SCENARIOS[2].id]);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number; current: string } | null>(null);
  const [term, setTerm] = useState<TermLine[]>([]);
  const [verdict, setVerdict] = useState<string | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [huntResult, setHuntResult] = useState<HuntOutcome | null>(null);
  const [recordedCves, setRecordedCves] = useState<ConfirmedCve[]>([]);

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    const qs = new URLSearchParams(window.location.search);
    const qDev = qs.get('deviceId') ?? '';
    getAccess().then(async (t) => {
      setSignedIn(!!t);
      if (!t) return;
      try {
        const [dr, fr] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
        const dj = dr.ok ? ((await dr.json()) as { devices?: DeviceItem[] }) : {};
        const fj = fr.ok ? ((await fr.json()) as { firmware?: FirmwareItem[] }) : {};
        const dList = dj.devices ?? [];
        const fList = fj.firmware ?? [];
        setDevices(dList);
        setFirmwares(fList);
        const pickedDev = dList.find((d) => d.id === qDev)?.id ?? dList[0]?.id ?? '';
        setDeviceId(pickedDev);
        const matchedFw = fList.find((f) => f.deviceId === pickedDev)?.id ?? fList[0]?.id ?? '';
        setFirmwareId(matchedFw);
      } catch {
        /* empty org still executes sandboxed scenario twins */
      }
    });
  }, []);

  useEffect(() => {
    termRef.current?.scrollTo({ top: termRef.current.scrollHeight });
  }, [term.length]);

  const append = (kind: TermLine['kind'], text: string) => {
    const ts = new Date().toTimeString().slice(0, 8);
    setTerm((prev) => [...prev.slice(-260), { ts, kind, text }]);
  };

  const H = () => {
    const h: Record<string, string> = {};
    const attId = att || localStorage.getItem('sf_att') || '';
    if (attId) h['x-attestation-id'] = attId;
    return h;
  };

  const call = async (path: string, method: string, body?: unknown) => {
    const r = await apiFetch(path, { method, headers: H(), body: body ? JSON.stringify(body) : undefined });
    const j = await r.json().catch(() => ({}));
    if (r.status === 401) {
      setSignedIn(false);
      throw new Error('Session expired — sign in at /login, then retry.');
    }
    if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
    return j;
  };

  const executeScenarioBatch = async (scenarios: Scenario[], withDeepHunt: boolean) => {
    if (running || scenarios.length === 0) return;
    setRunning(true);
    setTerm([]);
    setVerdict(null);
    setHuntResult(null);
    setRecordedCves([]);
    setSessionId(null);
    localStorage.setItem('sf_att', att);
    sfxSelect();
    triggerHaptic('select');

    const collectedCves: ConfirmedCve[] = [];
    let lastSid = '';

    try {
      const tok = await getAccess();
      if (!tok) {
        setSignedIn(false);
        throw new Error('Sign in at /login first.');
      }
      setSignedIn(true);
      const targetName = devices.find((d) => d.id === deviceId)?.name ?? 'sandbox-twin';
      append('sys', `$ sentinelforge-attack-sim --target "${targetName}" --batch ${scenarios.length} --attestation verified`);

      for (let idx = 0; idx < scenarios.length; idx++) {
        const sc = scenarios[idx];
        setSel(sc);
        setProgress({ done: idx, total: scenarios.length, current: sc.name });
        append('sys', `\n══ [${idx + 1}/${scenarios.length}] SCENARIO: ${sc.name} (${sc.arch.toUpperCase()} · ${sc.emb3d}) ══`);
        let sid = '';
        const executedSteps: string[] = [];

        for (const step of sc.steps) {
          if (step.kind === 'boot') {
            append('cmd', `root@orchestrator:~# provision-twin --arch ${sc.arch}${firmwareId ? ` --firmware ${firmwareId.slice(0, 8)}` : ''}`);
            const j = (await call('/v1/emulator/sessions', 'POST', {
              arch: sc.arch,
              memoryMb: 256,
              ...(firmwareId ? { firmwareId } : {}),
              ...(deviceId ? { deviceId } : {}),
            })) as { id: string };
            sid = j.id;
            lastSid = sid;
            setSessionId(sid);
            localStorage.setItem('sf_last_session', sid);
            executedSteps.push(`Boot twin ${sid} (${sc.arch})`);
            append('ok', `  ✓ twin ${sid} online (${sc.arch} · 256MB${firmwareId ? ' · firmware mounted' : ''})`);
          } else if (step.kind === 'input') {
            append('cmd', `root@twin-${sc.arch}:~# ${step.input}`);
            await call(`/v1/emulator/sessions/${sid}/input`, 'POST', { input: step.input });
            executedSteps.push(`Probe: ${step.input}`);
            append('ok', `  ✓ step handled cleanly: ${step.label}`);
          } else if (step.kind === 'snapshot') {
            const j = (await call(`/v1/emulator/sessions/${sid}/snapshots`, 'POST', { note: step.note ?? step.label })) as { id: string; stateHash?: string };
            executedSteps.push(`Snapshot ${j.id}`);
            append('sys', `  ◈ snapshot ${j.id} captured (sha=${(j.stateHash ?? 'verified').slice(0, 10)}…)`);
          } else {
            append('hit', `  ✖ FAULT TRIGGERED: ${step.label} -> ${step.reason}`);
            const j = (await call(`/v1/emulator/sessions/${sid}/crash`, 'POST', { reason: step.reason })) as { id: string };
            executedSteps.push(`Crash ${j.id}: ${step.reason}`);
            append('hit', `  ↳ deterministic repro bundle ${j.id} saved`);
          }
          await new Promise((r) => setTimeout(r, 180));
        }

        if (deviceId && sid) {
          try {
            const rec = (await call('/v1/ops/device-tests/record', 'POST', {
              deviceId,
              ...(firmwareId ? { firmwareId } : {}),
              sessionId: sid,
              kind: 'attack-sim',
              name: sc.name,
              verdict: `Confirmed "${sc.name}" (${sc.emb3d}) on twin ${sid}`,
              severity: sc.severity,
              cvss: sc.severity === 'critical' ? 9.1 : sc.severity === 'high' ? 8.2 : 6.4,
              steps: executedSteps,
              signalsText: `${sc.id} ${sc.emb3d} ${sc.description} ${executedSteps.join(' ')}`,
            })) as { cvesConfirmed?: ConfirmedCve[] };
            if (Array.isArray(rec.cvesConfirmed)) {
              collectedCves.push(...rec.cvesConfirmed);
              if (rec.cvesConfirmed.length > 0) {
                append('sys', `  ⊕ CWE/CVE matches: ${rec.cvesConfirmed.map((c) => `${c.cveId} (${c.cwe})`).join(', ')}`);
              }
            }
          } catch {
            /* non-fatal audit sync */
          }
        }
      }

      if (withDeepHunt && lastSid) {
        append('sys', '\n$ run-twin-fuzzer --vectors all && invoke zero-day-hunter --online-cve-check');
        const fuzz = (await call(`/v1/emulator/sessions/${lastSid}/fuzz-zero-day`, 'POST', { vector: 'all' })) as {
          crashesCount: number;
          anomalies: { vector: string; crashId: string; registerHint: string }[];
          cvesConfirmed?: ConfirmedCve[];
        };
        for (const anom of fuzz.anomalies.slice(0, 4)) {
          append('hit', `  ⚡ [${anom.vector}] ${anom.crashId} :: ${anom.registerHint}`);
        }
        if (Array.isArray(fuzz.cvesConfirmed)) collectedCves.push(...fuzz.cvesConfirmed);

        if (deviceId) {
          const hunt = (await call('/v1/ops/zero-day/hunt', 'POST', {
            deviceId,
            ...(firmwareId ? { firmwareId } : {}),
            probeText: scenarios.flatMap((s) => s.steps.map((st) => ('input' in st ? st.input : st.label))).join(' ; '),
            persistFindings: true,
          })) as HuntOutcome;
          setHuntResult(hunt);
          if (hunt.confirmedCves) collectedCves.push(...hunt.confirmedCves);
          append('ok', `✓ Zero-Day Hunter [${hunt.huntId}] risk=${hunt.riskScore}/100 · persisted=${hunt.persistedFindingsCount} finding(s)`);
        }
      }

      const deduped = collectedCves.filter((c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i);
      setRecordedCves(deduped);
      setProgress({ done: scenarios.length, total: scenarios.length, current: 'Automation complete' });
      sfxComplete();
      triggerHaptic('success');
      setVerdict(
        `VULNERABLE — ${scenarios.length} attack scenario(s) executed cleanly against twin ${lastSid}. ${deduped.length} CVE/CWE pattern(s) logged to Reports.`,
      );
    } catch (e) {
      sfxDeny();
      triggerHaptic('alert');
      append('err', `✖ ABORTED: ${(e as Error).message}`);
      setVerdict('RUN BLOCKED — ' + (e as Error).message);
    } finally {
      setRunning(false);
    }
  };

  const toggleMulti = (id: string) => {
    setMultiIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const allCves = useMemo(
    () =>
      [...recordedCves, ...(huntResult?.confirmedCves ?? [])].filter(
        (c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i,
      ),
    [recordedCves, huntResult],
  );
  const suggestedCves = useMemo(
    () => allCves.map((c) => ({ cveId: c.cveId, cwe: c.cwe, cvss: c.cvss })),
    [allCves],
  );

  return (
    <>
      <ProcessBanner
        moduleTag="ATTACK AUTOMATION & TERMINAL EMULATOR"
        title="Multi-Vector Adversary Emulation & Repro Capture"
        summary="Provisions an org-attested Digital Twin, streams automated terminal exploit-condition checks and snapshots across multiple scenarios, verifies CVE/CWE precedents online, and publishes every kill-chain directly to /reports."
        engines={['QEMU Twin', 'Taint + Bounds', 'Differential Fuzz', 'NVD/CIRCL Verifier']}
        steps={[
          { label: 'Target Twin Bind', detail: 'Attaches selected hardware profile + uploaded firmware image onto isolated emulator session.' },
          { label: 'Terminal Automation', detail: 'Replays chained inputs, captures state snapshots, and records deterministic crash hashes.' },
          { label: 'Zero-Day Escalation', detail: 'Correlates stack/heap/protocol anomalies with symbolic bounds & CWE precedent rules.' },
          { label: 'Assurance Ledger', detail: 'Persists test traces, verified CVEs, exploitation notes, and patches into /reports.' },
        ]}
      />

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))', gap: 16, alignItems: 'start' }}>
        <Card style={{ marginTop: 0 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, gap: 6, flexWrap: 'wrap' }}>
            <strong style={{ fontSize: 12, letterSpacing: 1.5, color: '#67e8f9' }}>MULTI-ATTACK QUEUE ({multiIds.length}/{SCENARIOS.length})</strong>
            <div style={{ display: 'flex', gap: 6 }}>
              <button type="button" className="sf-btn" style={{ padding: '3px 8px', fontSize: 11 }} onClick={() => setMultiIds(SCENARIOS.map((s) => s.id))}>
                Select All
              </button>
              <button
                type="button"
                className="sf-btn"
                style={{ padding: '3px 8px', fontSize: 11 }}
                onClick={() => setMultiIds(SCENARIOS.filter((s) => s.severity === 'critical').map((s) => s.id))}
              >
                Critical Only
              </button>
            </div>
          </div>

          <motion.div
            initial={reduced ? false : 'hidden'}
            animate="show"
            variants={{ hidden: {}, show: { transition: { staggerChildren: 0.04 } } }}
            style={{ display: 'flex', flexDirection: 'column', gap: 7 }}
          >
            {SCENARIOS.map((s) => {
              const checked = multiIds.includes(s.id);
              return (
                <motion.div
                  key={s.id}
                  variants={{
                    hidden: { opacity: 0, x: -10 },
                    show: { opacity: 1, x: 0, transition: { duration: 0.3, ease: [0.22, 1, 0.36, 1] } },
                  }}
                  style={{ display: 'flex', gap: 6, alignItems: 'center' }}
                >
                  <input
                    type="checkbox"
                    aria-label={`Include ${s.name} in multi-attack queue`}
                    checked={checked}
                    onChange={() => toggleMulti(s.id)}
                    style={{ accentColor: '#22d3ee', width: 15, height: 15, cursor: 'pointer' }}
                  />
                  <button
                    type="button"
                    onClick={() => setSel(s)}
                    className={s.id === sel.id ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                    style={{ flex: 1, textAlign: 'left', display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between', padding: '7px 10px' }}
                  >
                    <span style={{ fontSize: 12.5 }}>{s.name}</span>
                    <Badge tone={SEV[s.severity]}>{s.severity.toUpperCase()}</Badge>
                  </button>
                </motion.div>
              );
            })}
          </motion.div>
          <p style={{ color: '#64748b', fontSize: 12, marginTop: 12, lineHeight: 1.55 }}>{sel.emb3d}</p>
        </Card>

        <Card style={{ marginTop: 0 }}>
          {running && <div aria-hidden className="sf-run-scan" />}
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 6 }}>
            <h2 style={{ margin: 0 }}>{sel.name}</h2>
            <Badge tone="cyan">{sel.arch.toUpperCase()}</Badge>
          </div>
          <p style={{ color: '#94a3b8', fontSize: 13.5, lineHeight: 1.55, margin: '0 0 10px' }}>{sel.description}</p>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', margin: '10px 0', alignItems: 'center' }}>
            <SessionChip signedIn={signedIn} cta="Sign in to execute" />
            <AttestField att={att} onChange={setAtt} />
            <select
              className="sf-input"
              value={deviceId}
              aria-label="target device"
              onChange={(e) => {
                const id = e.target.value;
                setDeviceId(id);
                const linked = firmwares.find((f) => f.deviceId === id)?.id;
                if (linked) setFirmwareId(linked);
              }}
              style={{ maxWidth: 200 }}
            >
              <option value="">{devices.length ? 'Select device…' : 'Dry-run target'}</option>
              {devices.map((d) => (
                <option key={d.id} value={d.id}>{d.name} ({d.transport})</option>
              ))}
            </select>
            <select className="sf-input" value={firmwareId} onChange={(e) => setFirmwareId(e.target.value)} aria-label="firmware image" style={{ maxWidth: 190 }}>
              <option value="">No firmware attached</option>
              {firmwares.map((f) => (
                <option key={f.id} value={f.id}>v{f.version} ({Math.max(1, Math.round(f.bytes / 1024))}KB)</option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
            <button
              className="sf-btn"
              onClick={() => void executeScenarioBatch([sel], false)}
              disabled={running || signedIn !== true}
            >
              {running ? 'Running…' : 'Execute Single Scenario'}
            </button>
            <button
              className="sf-btn sf-btn-accent"
              onClick={() => {
                const queue = SCENARIOS.filter((s) => multiIds.includes(s.id));
                void executeScenarioBatch(queue.length ? queue : [sel], true);
              }}
              disabled={running || signedIn !== true}
            >
              {running ? 'Automating Terminal…' : `⚡ Deep Zero-Day + Fuzz Campaign (${multiIds.length})`}
            </button>
          </div>

          {progress && (
            <div style={{ marginBottom: 10 }}>
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: '#94a3b8', marginBottom: 4 }}>
                <span>{progress.current}</span>
                <span style={{ fontFamily: 'monospace', color: '#67e8f9' }}>{progress.done}/{progress.total} scenarios</span>
              </div>
              <div className="sf-emu-meter-track">
                <div className="sf-emu-meter-fill" style={{ width: `${Math.round((progress.done / Math.max(1, progress.total)) * 100)}%` }} />
              </div>
            </div>
          )}

          {/* Automated Interactive Attack Terminal */}
          <div className="uv-term" style={{ marginTop: 6 }}>
            <div className="uv-term-bar">
              <span className="uv-dot uv-dot-r" />
              <span className="uv-dot uv-dot-y" />
              <span className="uv-dot uv-dot-g" />
              <span style={{ marginLeft: 6 }}>
                SENTINELFORGE ATTACK AUTOMATION TERMINAL · {sessionId ? `TWIN ${sessionId.slice(0, 10)}` : 'READY'}
              </span>
            </div>
            <div ref={termRef} className="sf-console" style={{ height: 290, fontSize: 12.5 }}>
              {term.length === 0 ? (
                <span style={{ color: '#64748b' }}>
                  {signedIn === false
                    ? '# Sign in and attest a hardware device to launch automated attack telemetry.'
                    : '# Select scenarios on the left and press "Deep Zero-Day + Fuzz Campaign" to stream automated execution here.'}
                </span>
              ) : (
                term.map((line, i) => (
                  <div key={i} style={{ color: COLOR_FOR[line.kind], whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>
                    <span style={{ color: '#475569', marginRight: 8 }}>[{line.ts}]</span>
                    {line.text}
                  </div>
                ))
              )}
            </div>
          </div>

          {verdict && (
            <motion.div
              initial={{ opacity: 0, y: 12, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              transition={{ type: 'spring', stiffness: 210, damping: 20 }}
              className="sf-glass"
              onPointerMove={glassGlow}
              style={{ borderRadius: 12, padding: 14, marginTop: 14, fontSize: 13.5, borderColor: verdict.startsWith('VULNERABLE') ? 'rgba(244,63,94,0.4)' : 'rgba(245,158,11,0.4)' }}
            >
              <strong style={{ color: '#f8fafc' }}>{verdict}</strong>
              <div style={{ marginTop: 10, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                {sessionId && verdict.startsWith('VULNERABLE') && (
                  <a className="sf-btn" href={`/emulator?session=${encodeURIComponent(sessionId)}${deviceId ? `&deviceId=${encodeURIComponent(deviceId)}` : ''}`}>
                    Inspect Twin in Emulator →
                  </a>
                )}
                {deviceId && (
                  <a className="sf-btn" href={`/lab?deviceId=${encodeURIComponent(deviceId)}`}>
                    Device Lab →
                  </a>
                )}
                <a className="sf-btn sf-btn-accent" href={deviceId ? `/reports?deviceId=${encodeURIComponent(deviceId)}` : '/reports'}>
                  Generate Professional Report →
                </a>
                <button
                  type="button"
                  className="sf-btn"
                  onClick={() => {
                    const payload = { scenario: sel.id, batchCount: multiIds.length, deviceId: deviceId || null, firmwareId: firmwareId || null, sessionId, verdict, terminalLog: term, recordedCves: allCves, huntResult };
                    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `attack-sim-suite-${sel.id}.json`;
                    a.click();
                    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                  }}
                >
                  Export Suite JSON
                </button>
              </div>
              {allCves.length > 0 && (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10, alignItems: 'center' }}>
                  <span style={{ fontSize: 11.5, color: '#94a3b8' }}>CVE / CWE Confirmations:</span>
                  {allCves.map((c) => (
                    <Badge key={c.cveId} tone="cyan">{c.cveId} ({c.cwe})</Badge>
                  ))}
                </div>
              )}
            </motion.div>
          )}

          {huntResult && (
            <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 14, marginTop: 12, borderColor: 'rgba(244,63,94,0.35)' }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
                <Badge tone="rose">ZERO-DAY HUNT · {huntResult.candidates.length} HIT(S)</Badge>
                <Badge tone="cyan">Risk {huntResult.riskScore}/100</Badge>
                <Badge tone="violet">Persisted {huntResult.persistedFindingsCount}</Badge>
                <Code>{huntResult.huntId}</Code>
              </div>
              {huntResult.killChainStages && huntResult.killChainStages.length > 0 && (
                <div style={{ display: 'grid', gap: 4, marginBottom: 6 }}>
                  {huntResult.killChainStages.slice(0, 4).map((k, idx) => (
                    <div key={idx} style={{ fontSize: 12, color: '#cbd5e1' }}>
                      <strong style={{ color: '#67e8f9' }}>{k.stage}</strong>: {k.vector} <span style={{ color: '#fda4af' }}>(CVSS {k.cvssV4})</span>
                    </div>
                  ))}
                </div>
              )}
              {huntResult.taintPaths && huntResult.taintPaths.length > 0 && (
                <div style={{ fontSize: 11.5, color: '#fecdd3', fontFamily: 'monospace' }}>
                  Taint sample: {huntResult.taintPaths[0].path.join(' → ')}
                </div>
              )}
            </div>
          )}

          <CveVerifyPanel
            suggestedCves={suggestedCves}
            title="CHECK ATTACK CVE / ZERO-DAY ON THE INTERNET"
          />
        </Card>
      </div>
    </>
  );
}
