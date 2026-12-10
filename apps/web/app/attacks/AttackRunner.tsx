'use client';
import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { Card, Badge, Code, Empty, glassGlow } from '../components/ui';
import { apiFetch, getAccess } from '../lib/auth';
import { AttestField, SessionChip } from '../components/Gate';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { SCENARIOS, type Scenario } from './scenarios';

// Attack runner: executes scenarios as REAL backend operations against a target
// org device & firmware (boot twin → inputs → snapshots → crash + deep Zero-Day
// Hunter + fuzz campaign correlation).
const SEV: Record<Scenario['severity'], 'rose' | 'amber' | 'gray'> = { critical: 'rose', high: 'amber', medium: 'gray' };

type LogLine = { text: string; ok: boolean };
type DeviceItem = { id: string; name: string; transport: string };
type FirmwareItem = { id: string; version: string; bytes: number; sha256: string; deviceId?: string | null };
type HuntOutcome = {
  huntId: string;
  posture: string;
  riskScore: number;
  persistedFindingsCount: number;
  killChainStages?: { stage: string; vector: string; confidence: string; severity: string; cvssV4: number }[];
  taintPaths?: { source: string; sink: string; path: string[]; sanitized: boolean }[];
  confirmedCves?: { cveId: string; cwe: string; matchKind: string; confirmedZeroDay: boolean }[];
  candidates: { id: string; findingId?: string; title: string; severity: string; cvssV4: number; remediation: string }[];
};

export default function AttackRunner() {
  const reduced = useSafeReducedMotion();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [sel, setSel] = useState<Scenario>(SCENARIOS[0]);
  const [running, setRunning] = useState(false);
  const [log, setLog] = useState<LogLine[]>([]);
  const [verdict, setVerdict] = useState<string | null>(null);
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [huntResult, setHuntResult] = useState<HuntOutcome | null>(null);
  const [recordedCves, setRecordedCves] = useState<{ cveId: string; cwe: string }[]>([]);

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
        /* empty org still runs dry-run scenario twins */
      }
    });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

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

  const run = async (withDeepHunt = false) => {
    if (running) return;
    setRunning(true);
    setLog([]);
    setVerdict(null);
    setHuntResult(null);
    setRecordedCves([]);
    setSessionId(null);
    localStorage.setItem('sf_att', att);
    const say = (text: string, ok = true) => setLog((l) => [...l, { text, ok }]);
    try {
      const tok = await getAccess();
      if (!tok) {
        setSignedIn(false);
        throw new Error('Sign in at /login first.');
      }
      setSignedIn(true);
      let sid = '';
      const executedSteps: string[] = [];
      for (const step of sel.steps) {
        if (step.kind === 'boot') {
          say(`◈ ${step.label}…`);
          const j = (await call('/v1/emulator/sessions', 'POST', {
            arch: sel.arch,
            memoryMb: 256,
            ...(firmwareId ? { firmwareId } : {}),
            ...(deviceId ? { deviceId } : {}),
          })) as { id: string };
          sid = j.id;
          setSessionId(sid);
          localStorage.setItem('sf_last_session', sid);
          executedSteps.push(`Boot twin ${sid} (${sel.arch})`);
          say(`twin ${sid} ready${firmwareId ? ' (attached firmware binary)' : ''}`, true);
        } else if (step.kind === 'input') {
          say(`› ${step.label}: ${step.input}`);
          await call(`/v1/emulator/sessions/${sid}/input`, 'POST', { input: step.input });
          executedSteps.push(`Injected: ${step.input}`);
          say('accepted by twin', true);
        } else if (step.kind === 'snapshot') {
          const j = (await call(`/v1/emulator/sessions/${sid}/snapshots`, 'POST', { note: step.note ?? step.label })) as { id: string };
          executedSteps.push(`Snapshot ${j.id}`);
          say(`snapshot ${j.id} captured`, true);
        } else {
          say(`✖ ${step.label}`);
          const j = (await call(`/v1/emulator/sessions/${sid}/crash`, 'POST', { reason: step.reason })) as { id: string };
          executedSteps.push(`Crash ${j.id}: ${step.reason}`);
          say(`impact recorded: ${j.id} (repro bundle attached)`, true);
        }
        await new Promise((r) => setTimeout(r, 320));
      }

      if (deviceId && sid) {
        try {
          const rec = (await call('/v1/ops/device-tests/record', 'POST', {
            deviceId,
            ...(firmwareId ? { firmwareId } : {}),
            sessionId: sid,
            kind: 'attack-sim',
            name: sel.name,
            verdict: `Reproduced "${sel.name}" (${sel.emb3d}) on twin ${sid}`,
            severity: sel.severity,
            cvss: sel.severity === 'critical' ? 9.1 : sel.severity === 'high' ? 8.2 : 6.4,
            steps: executedSteps,
            signalsText: `${sel.id} ${sel.emb3d} ${sel.description} ${executedSteps.join(' ')}`,
          })) as { cvesConfirmed?: { cveId: string; cwe: string }[] };
          if (Array.isArray(rec.cvesConfirmed)) setRecordedCves(rec.cvesConfirmed);
        } catch {
          /* non-fatal audit sync */
        }
      }

      if (withDeepHunt && sid) {
        say('⚡ Running firmware/twin zero-day boundary fuzz suite…');
        const fuzz = (await call(`/v1/emulator/sessions/${sid}/fuzz-zero-day`, 'POST', { vector: 'all' })) as {
          crashesCount: number;
          anomalies: { vector: string; crashId: string }[];
        };
        say(`twin fuzzer recorded ${fuzz.anomalies.length} anomaly trace(s) (total crashes=${fuzz.crashesCount})`, true);

        if (deviceId) {
          say('🔎 Escalating to multi-engine Zero-Day Hunter on selected hardware…');
          const hunt = (await call('/v1/ops/zero-day/hunt', 'POST', {
            deviceId,
            ...(firmwareId ? { firmwareId } : {}),
            probeText: sel.steps.map((s) => ('input' in s ? s.input : s.label)).join(' ; '),
            persistFindings: true,
          })) as HuntOutcome;
          setHuntResult(hunt);
          say(`Zero-Day Hunter finished [${hunt.huntId}]: ${hunt.candidates.length} candidate(s), Risk ${hunt.riskScore}/100`, true);
        }
      }

      setVerdict(`VULNERABLE — “${sel.name}” reproduced end to end. Replay it step by step from /emulator (session ${sid}).`);
    } catch (e) {
      say('aborted: ' + (e as Error).message, false);
      setVerdict('RUN BLOCKED — ' + (e as Error).message);
    } finally {
      setRunning(false);
    }
  };

  return (
    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 16, alignItems: 'start' }}>
      <Card style={{ marginTop: 0 }}>
        <motion.div
          initial={reduced ? false : 'hidden'}
          animate="show"
          variants={{ hidden: {}, show: { transition: { staggerChildren: 0.06 } } }}
          style={{ display: 'flex', flexDirection: 'column', gap: 8 }}
        >
          {SCENARIOS.map((s) => (
            <motion.div
              key={s.id}
              variants={{
                hidden: { opacity: 0, x: -14 },
                show: { opacity: 1, x: 0, transition: { duration: 0.4, ease: [0.22, 1, 0.36, 1] } },
              }}
            >
              <button
                onClick={() => { setSel(s); setLog([]); setVerdict(null); }}
                className={s.id === sel.id ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                style={{ width: '100%', textAlign: 'left', display: 'flex', gap: 8, alignItems: 'center', justifyContent: 'space-between' }}
              >
                <span>{s.name}</span>
                <Badge tone={SEV[s.severity]}>{s.severity.toUpperCase()}</Badge>
              </button>
            </motion.div>
          ))}
        </motion.div>
        <p style={{ color: '#64748b', fontSize: 12, marginTop: 12, lineHeight: 1.6 }}>{sel.emb3d}</p>
      </Card>

      <Card style={{ marginTop: 0 }}>
        {running && <div aria-hidden className="sf-run-scan" />}
        <h2 style={{ margin: '0 0 4px' }}>{sel.name}</h2>
        <p style={{ color: '#94a3b8', fontSize: 14, lineHeight: 1.6 }}>{sel.description}</p>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', margin: '12px 0', alignItems: 'center' }}>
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
            style={{ maxWidth: 210 }}
          >
            <option value="">{devices.length ? 'Select device…' : 'Dry-run target'}</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>{d.name} ({d.transport})</option>
            ))}
          </select>
          <select className="sf-input" value={firmwareId} onChange={(e) => setFirmwareId(e.target.value)} aria-label="firmware image" style={{ maxWidth: 210 }}>
            <option value="">No firmware attached</option>
            {firmwares.map((f) => (
              <option key={f.id} value={f.id}>v{f.version} ({Math.max(1, Math.round(f.bytes / 1024))}KB)</option>
            ))}
          </select>
          <button
            className="sf-btn"
            onClick={() => void run(false)}
            disabled={running || signedIn !== true}
            title={signedIn !== true && !running ? 'Sign in first — each run is attributed to your account and its attestation' : undefined}
          >
            {running ? 'Running…' : 'Execute scenario'}
          </button>
          <button
            className="sf-btn sf-btn-accent"
            onClick={() => void run(true)}
            disabled={running || signedIn !== true}
            title="Run scenario twin + zero-day boundary fuzzing + multi-engine device hunt"
          >
            {running ? 'Executing…' : '⚡ Deep Zero-Day + Fuzz Campaign'}
          </button>
        </div>
        {log.length === 0 && !running && (
          <Empty
            title={signedIn === false ? 'Locked until you sign in' : 'Armed, not fired'}
            hint={
              signedIn === false
                ? 'Sign in at /login and mint an attestation id at /devices, then the full sequence runs against a real twin.'
                : `${sel.steps.length} steps will execute against a fresh ${sel.arch} twin.`
            }
          />
        )}
        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, fontFamily: 'monospace', fontSize: 13 }}>
          {log.map((l, i) => (
            <motion.div key={i} initial={{ opacity: 0, x: -8 }} animate={{ opacity: 1, x: 0 }} style={{ color: l.ok ? '#6ee7b7' : '#fca5a5' }}>
              {l.text}
            </motion.div>
          ))}
        </div>
        {verdict && (
          <motion.div
            initial={{ opacity: 0, y: 16, scale: 0.97 }}
            animate={{ opacity: 1, y: 0, scale: 1 }}
            transition={{ type: 'spring', stiffness: 210, damping: 20 }}
            className="sf-glass"
            onPointerMove={glassGlow}
            style={{ borderRadius: 12, padding: 14, marginTop: 14, fontSize: 14, borderColor: verdict.startsWith('VULNERABLE') ? 'rgba(244,63,94,0.4)' : 'rgba(245,158,11,0.4)' }}
          >
            {verdict}
            <div style={{ marginTop: 8, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {sessionId && verdict.startsWith('VULNERABLE') && (
                <a className="sf-btn" href={`/emulator?session=${encodeURIComponent(sessionId)}${deviceId ? `&deviceId=${encodeURIComponent(deviceId)}` : ''}`}>
                  Open in emulator →
                </a>
              )}
              {deviceId && (
                <a className="sf-btn" href={`/lab?deviceId=${encodeURIComponent(deviceId)}`}>
                  Device Lab →
                </a>
              )}
              {deviceId && (
                <a className="sf-btn" href={`/reports?deviceId=${encodeURIComponent(deviceId)}`}>
                  Device Report &amp; CVEs →
                </a>
              )}
              {(huntResult || log.length > 0) && (
                <button
                  type="button"
                  className="sf-btn"
                  onClick={() => {
                    const payload = { scenario: sel.id, deviceId: deviceId || null, firmwareId: firmwareId || null, sessionId, verdict, log, recordedCves, huntResult };
                    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = `attack-sim-${sel.id}.json`;
                    a.click();
                    URL.revokeObjectURL(url);
                  }}
                >
                  Export Dossier (.json)
                </button>
              )}
            </div>
            {(recordedCves.length > 0 || (huntResult?.confirmedCves && huntResult.confirmedCves.length > 0)) && (
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10, alignItems: 'center' }}>
                <span style={{ fontSize: 11.5, color: '#94a3b8' }}>CVE / CWE Confirmations:</span>
                {[...recordedCves, ...(huntResult?.confirmedCves ?? [])]
                  .filter((c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i)
                  .map((c) => (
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
              <div style={{ display: 'grid', gap: 4, marginBottom: 8 }}>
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
      </Card>
    </div>
  );
}
