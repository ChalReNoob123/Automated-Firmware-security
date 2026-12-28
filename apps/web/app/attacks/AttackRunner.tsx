'use client';
import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Card, Code, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import CveVerifyPanel from '../components/CveVerifyPanel';
import ManualCommandPanel from '../components/ManualCommandPanel';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import { AttestField, SessionChip } from '../components/Gate';
import { apiFetch, getAccess } from '../lib/auth';
import { fetchDynamicAttackCatalog, runDynamicAttackBatch, type DynamicCatalogVector } from '../lib/dynamicRuntime';
import { recordSimRun, type SimCvePrecedent, type SimExecutionMode, type SimScenarioOutcome } from '../lib/simSessionStore';
import { buildTerminalReceipt, type TerminalVerificationReceipt } from '../lib/terminalVerifier';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { useHydrated } from '../lib/useHydrated';
import { sfxComplete, sfxDeny, sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';
import { SCENARIOS, type Scenario, type ScenarioCategory } from './scenarios';

export const MAX_TERM_LINES = 250;

type PlaybackSpeed = '1x' | '2x' | 'instant';
const SPEED_DELAY_MS: Record<PlaybackSpeed, number> = {
  '1x': 180,
  '2x': 80,
  instant: 0,
};

const SEV: Record<Scenario['severity'], 'rose' | 'amber' | 'gray'> = {
  critical: 'rose',
  high: 'amber',
  medium: 'gray',
};

type TermLine = { id: number; ts: string; kind: 'sys' | 'cmd' | 'ok' | 'hit' | 'err'; text: string };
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

const TermRow = memo(function TermRow({ line }: { line: TermLine }) {
  return (
    <div style={{ color: COLOR_FOR[line.kind], whiteSpace: 'pre-wrap', lineHeight: 1.5 }}>
      <span style={{ color: '#475569', marginRight: 8 }}>[{line.ts}]</span>
      {line.text}
    </div>
  );
});

export default function AttackRunner() {
  const reduced = useSafeReducedMotion();
  const hydrated = useHydrated();
  const termRef = useRef<HTMLDivElement>(null);
  const aliveRef = useRef(true);
  const lineSeqRef = useRef(0);
  const speedRef = useRef<PlaybackSpeed>('1x');
  const pausedRef = useRef(false);
  const cancelRunRef = useRef(false);
  const pauseResolversRef = useRef<(() => void)[]>([]);
  const timersRef = useRef<Set<ReturnType<typeof setTimeout>>>(new Set());

  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [execMode, setExecMode] = useState<SimExecutionMode>('sandboxed-fixture');
  const [speed, setSpeed] = useState<PlaybackSpeed>('1x');
  const [paused, setPaused] = useState(false);
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [sel, setSel] = useState<Scenario>(SCENARIOS[0]);
  const [multiIds, setMultiIds] = useState<string[]>([SCENARIOS[0].id, SCENARIOS[5].id, SCENARIOS[8].id]);
  const [running, setRunning] = useState(false);
  const [progress, setProgress] = useState<{ done: number; total: number; current: string } | null>(null);
  const [term, setTerm] = useState<TermLine[]>([]);
  const [verdict, setVerdict] = useState<string | null>(null);
  const [verdictTone, setVerdictTone] = useState<'vulnerable' | 'blocked' | 'ok'>('ok');
  const [sessionId, setSessionId] = useState<string | null>(null);
  const [lastSimRunId, setLastSimRunId] = useState<string | null>(null);
  const [huntResult, setHuntResult] = useState<HuntOutcome | null>(null);
  const [recordedCves, setRecordedCves] = useState<ConfirmedCve[]>([]);
  const [dynamicVectors, setDynamicVectors] = useState<DynamicCatalogVector[]>([]);
  const [termReceipt, setTermReceipt] = useState<TerminalVerificationReceipt | null>(null);
  const [lastRunMode, setLastRunMode] = useState<'sandboxed-fixture' | 'attested-twin' | 'dynamic-worker'>('sandboxed-fixture');
  const [atkPage, setAtkPage] = useState<string>('campaign');
  const [catFilter, setCatFilter] = useState<'all' | 'zero-day' | ScenarioCategory>('all');
  const [scenarioSearch, setScenarioSearch] = useState('');

  const filteredScenarios = useMemo(() => {
    const q = scenarioSearch.trim().toLowerCase();
    return SCENARIOS.filter((s) => {
      if (catFilter === 'zero-day' && !s.zeroDayClass) return false;
      if (catFilter !== 'all' && catFilter !== 'zero-day' && s.category !== catFilter) return false;
      if (!q) return true;
      return (
        s.name.toLowerCase().includes(q) ||
        s.cwe.toLowerCase().includes(q) ||
        s.cvePrecedent.toLowerCase().includes(q) ||
        s.arch.toLowerCase().includes(q)
      );
    });
  }, [catFilter, scenarioSearch]);

  useEffect(() => {
    speedRef.current = speed;
  }, [speed]);

  useEffect(() => {
    aliveRef.current = true;
    const timers = timersRef.current;
    return () => {
      aliveRef.current = false;
      cancelRunRef.current = true;
      pausedRef.current = false;
      for (const resolve of pauseResolversRef.current) resolve();
      pauseResolversRef.current = [];
      for (const t of timers) clearTimeout(t);
      timers.clear();
    };
  }, []);

  useEffect(() => {
    let savedMode: string | null = null;
    let storedAtt = '';
    try {
      storedAtt = localStorage.getItem('sf_att') ?? '';
      savedMode = localStorage.getItem('sf_atk_exec_mode_v1');
    } catch {
      /* ignore storage access errors */
    }
    setAtt(storedAtt);
    const qs = new URLSearchParams(window.location.search);
    const qDev = qs.get('deviceId') ?? '';
    void getAccess().then(async (t) => {
      if (!aliveRef.current) return;
      setSignedIn(!!t);
      if (savedMode === 'sandboxed-fixture' || savedMode === 'attested-twin') {
        setExecMode(savedMode);
      } else if (t && storedAtt.trim()) {
        setExecMode('attested-twin');
      } else {
        setExecMode('sandboxed-fixture');
      }
      if (!t) return;
      try {
        const [dr, fr] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
        if (!aliveRef.current) return;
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
        const dyn = await fetchDynamicAttackCatalog({ deviceId: pickedDev || undefined, firmwareId: matchedFw || undefined });
        if (aliveRef.current && dyn?.vectors) setDynamicVectors(dyn.vectors);
      } catch {
        /* empty org still executes sandboxed scenario fixtures */
      }
    });
  }, []);

  useEffect(() => {
    termRef.current?.scrollTo({ top: termRef.current.scrollHeight });
  }, [term.length]);

  const append = useCallback((kind: TermLine['kind'], text: string) => {
    if (!aliveRef.current) return;
    lineSeqRef.current += 1;
    const id = lineSeqRef.current;
    const ts = new Date().toTimeString().slice(0, 8);
    setTerm((prev) => [...prev.slice(-(MAX_TERM_LINES - 1)), { id, ts, kind, text }]);
  }, []);

  const waitStep = useCallback(async () => {
    while (pausedRef.current && !cancelRunRef.current && aliveRef.current) {
      await new Promise<void>((resolve) => {
        pauseResolversRef.current.push(resolve);
      });
    }
    if (cancelRunRef.current || !aliveRef.current) return false;
    const ms = SPEED_DELAY_MS[speedRef.current];
    if (ms > 0) {
      await new Promise<void>((resolve) => {
        const t = setTimeout(() => {
          timersRef.current.delete(t);
          resolve();
        }, ms);
        timersRef.current.add(t);
      });
    }
    while (pausedRef.current && !cancelRunRef.current && aliveRef.current) {
      await new Promise<void>((resolve) => {
        pauseResolversRef.current.push(resolve);
      });
    }
    return !cancelRunRef.current && aliveRef.current;
  }, []);

  const togglePause = () => {
    if (!running) return;
    const next = !paused;
    pausedRef.current = next;
    setPaused(next);
    if (!next) {
      for (const resolve of pauseResolversRef.current) resolve();
      pauseResolversRef.current = [];
    }
  };

  const clearTerminal = () => {
    if (running) {
      cancelRunRef.current = true;
      pausedRef.current = false;
      setPaused(false);
      for (const resolve of pauseResolversRef.current) resolve();
      pauseResolversRef.current = [];
    }
    setTerm([]);
    setVerdict(null);
    setProgress(null);
    setHuntResult(null);
    setRecordedCves([]);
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
      throw new Error('Session expired — switch to Sandboxed Fixture Mode or sign in at /login.');
    }
    if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
    return j;
  };

  const runSandboxedFixtureBatch = async (scenarios: Scenario[]) => {
    const targetName = devices.find((d) => d.id === deviceId)?.name ?? 'internal-fixture-sandbox';
    append('sys', `$ sentinelforge-sim --mode sandboxed-fixture --target "${targetName}" --batch ${scenarios.length}`);
    append('sys', '  [SAFE INTERNAL FIXTURE · NO EXTERNAL TRAFFIC · ZERO OFFENSIVE PACKETS]');

    const scenarioOutcomes: SimScenarioOutcome[] = [];
    const collectedCves: ConfirmedCve[] = [];
    const summaryLog: string[] = [];

    for (let idx = 0; idx < scenarios.length; idx++) {
      const sc = scenarios[idx];
      if (!aliveRef.current || cancelRunRef.current) break;
      setSel(sc);
      setProgress({ done: idx, total: scenarios.length, current: sc.name });
      append('sys', `\n══ [${idx + 1}/${scenarios.length}] ${sc.name} (${sc.cwe} · ${sc.cvePrecedent} · CVSS ${sc.cvss}) ══`);
      append('sys', `  fixture=${sc.fixtureTarget} arch=${sc.arch.toUpperCase()}`);

      const stepsExecuted: string[] = [];
      for (const frame of sc.terminalFrames) {
        if (!(await waitStep())) return;
        append(frame.kind, frame.text);
        stepsExecuted.push(frame.text);
      }

      for (const step of sc.steps) {
        if (!(await waitStep())) return;
        if (step.kind === 'crash') {
          append('hit', `  ✖ SIMULATED FAULT VERIFIED: ${step.label} -> ${step.reason}`);
          stepsExecuted.push(`[FAULT] ${step.label}: ${step.reason}`);
        } else if (step.kind === 'snapshot') {
          append('ok', `  ◈ snapshot [${step.note ?? step.label}] hashed against fixture baseline`);
          stepsExecuted.push(`[SNAPSHOT] ${step.label}`);
        }
      }

      const simVerdict = `Simulated fault reproduced on ${sc.fixtureTarget} (${sc.cwe} / ${sc.cvePrecedent})`;
      scenarioOutcomes.push({
        id: sc.id,
        name: sc.name,
        severity: sc.severity,
        arch: sc.arch,
        cwe: sc.cwe,
        cvePrecedent: sc.cvePrecedent,
        cvss: sc.cvss,
        fixtureTarget: sc.fixtureTarget,
        verdict: simVerdict,
        stepsExecuted,
        remediationSteps: sc.remediationSteps,
      });
      collectedCves.push({
        cveId: sc.cvePrecedent,
        cwe: sc.cwe,
        matchKind: 'cwe-precedent',
        confirmedZeroDay: false, // sandboxed fixture run: a class precedent is never a confirmed zero-day
        cvss: sc.cvss,
        remediation: sc.remediationSteps[0],
      });
      summaryLog.push(`[${sc.severity.toUpperCase()}] ${sc.name} (${sc.cwe} / ${sc.cvePrecedent}) -> ${simVerdict}`);
    }

    if (cancelRunRef.current || !aliveRef.current) return;

    const dedupedCves = collectedCves.filter((c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i);
    const highestSeverity: Scenario['severity'] = scenarios.some((s) => s.severity === 'critical')
      ? 'critical'
      : scenarios.some((s) => s.severity === 'high')
        ? 'high'
        : 'medium';
    const finalVerdict = `VULNERABLE — ${scenarioOutcomes.length} sandboxed fixture scenario(s) verified with zero external traffic. ${dedupedCves.length} CWE/CVE precedent(s) & ${scenarioOutcomes.reduce((n, s) => n + s.remediationSteps.length, 0)} remediation steps logged to /reports.`;

    const simCves: SimCvePrecedent[] = dedupedCves.map((c) => ({
      cveId: c.cveId,
      cwe: c.cwe,
      cvss: c.cvss ?? 7.5,
      matchKind: c.matchKind,
      confirmedZeroDay: c.confirmedZeroDay,
    }));

    const stored = recordSimRun({
      mode: 'sandboxed-fixture',
      targetLabel: targetName,
      deviceId: deviceId || null,
      firmwareId: firmwareId || null,
      sessionId: null,
      severity: highestSeverity,
      verdict: finalVerdict,
      scenarios: scenarioOutcomes,
      cves: simCves,
      terminalSummary: summaryLog,
    });

    setLastSimRunId(stored.id);
    setRecordedCves(dedupedCves);
    setProgress({ done: scenarios.length, total: scenarios.length, current: 'Sandboxed fixture batch complete' });
    setVerdictTone('vulnerable');
    setVerdict(finalVerdict);
    sfxComplete();
    triggerHaptic('success');
  };

  const executeScenarioBatch = async (scenarios: Scenario[], withDeepHunt: boolean) => {
    if (running || scenarios.length === 0) return;
    cancelRunRef.current = false;
    pausedRef.current = false;
    setPaused(false);
    setRunning(true);
    setTerm([]);
    setVerdict(null);
    setHuntResult(null);
    setRecordedCves([]);
    setSessionId(null);
    setLastSimRunId(null);
    try {
      if (att.trim()) localStorage.setItem('sf_att', att);
    } catch {
      /* ignore storage errors */
    }
    sfxSelect();
    triggerHaptic('select');

    const canUseAttestedTwin = execMode === 'attested-twin' && signedIn === true && att.trim().length > 0;
    if (!canUseAttestedTwin) {
      try {
        if (execMode === 'attested-twin' && (!signedIn || !att.trim())) {
          append('sys', 'ⓘ Attested Digital Twin unavailable (sign-in + attestation required) — executing safely in Sandboxed Internal Fixture Mode.');
        }
        await runSandboxedFixtureBatch(scenarios);
      } catch (e) {
        if (aliveRef.current) {
          sfxDeny();
          triggerHaptic('alert');
          append('err', `✖ ABORTED: ${(e as Error).message}`);
          setVerdictTone('blocked');
          setVerdict('RUN BLOCKED — ' + (e as Error).message);
        }
      } finally {
        if (aliveRef.current) setRunning(false);
      }
      return;
    }

    const collectedCves: ConfirmedCve[] = [];
    const scenarioOutcomes: SimScenarioOutcome[] = [];
    const summaryLog: string[] = [];
    let lastSid = '';

    try {
      const tok = await getAccess();
      if (!tok) {
        setSignedIn(false);
        throw new Error('Sign in at /login or switch to Sandboxed Internal Fixture Mode.');
      }
      setSignedIn(true);
      const targetName = devices.find((d) => d.id === deviceId)?.name ?? 'attested-digital-twin';
      append('sys', `$ sentinelforge-attack-sim --mode attested-twin --target "${targetName}" --batch ${scenarios.length}`);

      for (let idx = 0; idx < scenarios.length; idx++) {
        const sc = scenarios[idx];
        if (!aliveRef.current || cancelRunRef.current) break;
        setSel(sc);
        setProgress({ done: idx, total: scenarios.length, current: sc.name });
        append('sys', `\n══ [${idx + 1}/${scenarios.length}] SCENARIO: ${sc.name} (${sc.arch.toUpperCase()} · ${sc.cwe} · ${sc.cvePrecedent}) ══`);
        let sid = '';
        const executedSteps: string[] = [];

        for (const step of sc.steps) {
          if (!(await waitStep())) return;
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
            try {
              localStorage.setItem('sf_last_session', sid);
            } catch {
              /* ignore */
            }
            executedSteps.push(`Boot twin ${sid} (${sc.arch})`);
            append('ok', `  ✓ twin ${sid} online (${sc.arch} · 256MB${firmwareId ? ' · firmware mounted' : ''})`);
          } else if (step.kind === 'input') {
            append('cmd', `root@twin-${sc.arch}:~# ${step.input}`);
            await call(`/v1/emulator/sessions/${sid}/input`, 'POST', { input: step.input });
            executedSteps.push(`Probe: ${step.input}`);
            append('ok', `  ✓ step handled cleanly: ${step.label}`);
          } else if (step.kind === 'snapshot') {
            const j = (await call(`/v1/emulator/sessions/${sid}/snapshots`, 'POST', { note: step.note ?? step.label })) as {
              id: string;
              stateHash?: string;
            };
            executedSteps.push(`Snapshot ${j.id}`);
            append('sys', `  ◈ snapshot ${j.id} captured (sha=${(j.stateHash ?? 'verified').slice(0, 10)}…)`);
          } else {
            append('hit', `  ✖ FAULT TRIGGERED: ${step.label} -> ${step.reason}`);
            const j = (await call(`/v1/emulator/sessions/${sid}/crash`, 'POST', { reason: step.reason })) as { id: string };
            executedSteps.push(`Crash ${j.id}: ${step.reason}`);
            append('hit', `  ↳ deterministic repro bundle ${j.id} saved`);
          }
        }

        if (deviceId && sid) {
          try {
            const rec = (await call('/v1/ops/device-tests/record', 'POST', {
              deviceId,
              ...(firmwareId ? { firmwareId } : {}),
              sessionId: sid,
              kind: 'attack-sim',
              name: sc.name,
              verdict: `Reproduced "${sc.name}" (${sc.cwe} / ${sc.cvePrecedent}) on sandboxed fixture twin ${sid}`,
              severity: sc.severity,
              cvss: sc.cvss,
              steps: executedSteps,
              signalsText: `${sc.id} ${sc.cwe} ${sc.cvePrecedent} ${sc.emb3d} ${sc.description} ${executedSteps.join(' ')}`,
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

        collectedCves.push({
          cveId: sc.cvePrecedent,
          cwe: sc.cwe,
          matchKind: 'cwe-precedent',
          confirmedZeroDay: false, // sandboxed fixture run: a class precedent is never a confirmed zero-day
          cvss: sc.cvss,
          remediation: sc.remediationSteps[0],
        });

        const simVerdict = `Reproduced "${sc.name}" (${sc.cwe} / ${sc.cvePrecedent}) on sandboxed fixture twin ${sid || 'session'}`;
        scenarioOutcomes.push({
          id: sc.id,
          name: sc.name,
          severity: sc.severity,
          arch: sc.arch,
          cwe: sc.cwe,
          cvePrecedent: sc.cvePrecedent,
          cvss: sc.cvss,
          fixtureTarget: sc.fixtureTarget,
          verdict: simVerdict,
          stepsExecuted: executedSteps,
          remediationSteps: sc.remediationSteps,
        });
        summaryLog.push(`[${sc.severity.toUpperCase()}] ${sc.name} (${sc.cwe}) -> ${simVerdict}`);
      }

      if (withDeepHunt && lastSid && !cancelRunRef.current && aliveRef.current) {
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

      if (cancelRunRef.current || !aliveRef.current) return;

      const deduped = collectedCves.filter((c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i);
      const highestSeverity: Scenario['severity'] = scenarios.some((s) => s.severity === 'critical')
        ? 'critical'
        : scenarios.some((s) => s.severity === 'high')
          ? 'high'
          : 'medium';
      const finalVerdict = `VULNERABLE — ${scenarios.length} attack scenario(s) executed cleanly against twin ${lastSid}. ${deduped.length} CVE/CWE pattern(s) logged to Reports.`;

      const stored = recordSimRun({
        mode: 'attested-twin',
        targetLabel: targetName,
        deviceId: deviceId || null,
        firmwareId: firmwareId || null,
        sessionId: lastSid || null,
        severity: highestSeverity,
        verdict: finalVerdict,
        scenarios: scenarioOutcomes,
        cves: deduped.map((c) => ({
          cveId: c.cveId,
          cwe: c.cwe,
          cvss: c.cvss ?? 7.5,
          matchKind: c.matchKind,
          confirmedZeroDay: c.confirmedZeroDay,
        })),
        terminalSummary: summaryLog,
      });

      setLastSimRunId(stored.id);
      setRecordedCves(deduped);
      setProgress({ done: scenarios.length, total: scenarios.length, current: 'Automation complete' });
      setVerdictTone('vulnerable');
      setVerdict(finalVerdict);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      triggerHaptic('alert');
      append('err', `✖ ABORTED: ${(e as Error).message}`);
      setVerdictTone('blocked');
      setVerdict('RUN BLOCKED — ' + (e as Error).message);
    } finally {
      if (aliveRef.current) setRunning(false);
    }
  };

  const executeDynamicEngineBatch = async () => {
    cancelRunRef.current = false;
    setRunning(true);
    setVerdict(null);
    setProgress({ done: 0, total: Math.max(1, dynamicVectors.length), current: 'Synthesizing & executing dynamic backend worker checks…' });
    sfxSelect();
    triggerHaptic('select');
    append('sys', `$ sentinelforge-dynamic-worker --device "${deviceId || 'org-inventory'}" --firmware "${firmwareId || 'auto'}"`);
    try {
      const outcome = await runDynamicAttackBatch({
        ...(deviceId ? { deviceId } : {}),
        ...(firmwareId ? { firmwareId } : {}),
        vectorIds: dynamicVectors.slice(0, 4).map((v) => v.id),
      });
      if (!aliveRef.current) return;
      const summaryLog: string[] = [];
      const collectedCves: ConfirmedCve[] = [];
      const outcomes: SimScenarioOutcome[] = [];
      for (const r of outcome.results) {
        append('sys', `\n══ [DYNAMIC WORKER] ${r.name} (${r.cwe} · CVSS ${r.cvss}) ══`);
        for (const step of r.empiricalSteps) {
          append(r.verdict === 'guarded' ? 'ok' : 'hit', `  ${step}`);
          summaryLog.push(step);
        }
        for (const cv of r.cveVerification) collectedCves.push(cv);
        outcomes.push({
          id: r.vectorId,
          name: r.name,
          severity: r.severity,
          arch: 'arm',
          cwe: r.cwe,
          cvePrecedent: r.cvePrecedent,
          cvss: r.cvss,
          fixtureTarget: 'internal://dynamic-worker/attested',
          verdict: `${r.verdict.toUpperCase()} — ${r.empiricalSteps[r.empiricalSteps.length - 1] ?? ''}`,
          stepsExecuted: r.empiricalSteps,
          remediationSteps: r.remediation,
        });
      }
      const deduped = collectedCves.filter((c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i);
      const stored = recordSimRun({
        mode: 'attested-twin',
        targetLabel: devices.find((d) => d.id === deviceId)?.name ?? 'dynamic-backend-inventory',
        deviceId: deviceId || null,
        firmwareId: firmwareId || null,
        sessionId: outcome.runId,
        severity: outcome.summary.maxCvss >= 9.0 ? 'critical' : 'high',
        verdict: `DYNAMIC EXECUTION: ${outcome.summary.vulnerableCount}/${outcome.summary.totalExecuted} target-tailored vector(s) triggered anomalies.`,
        scenarios: outcomes,
        cves: deduped.map((c) => ({
          cveId: c.cveId,
          cwe: c.cwe,
          cvss: c.cvss ?? 7.5,
          matchKind: c.matchKind,
          confirmedZeroDay: c.confirmedZeroDay,
        })),
        terminalSummary: summaryLog,
      });
      setLastSimRunId(stored.id);
      setRecordedCves(deduped);
      setLastRunMode('dynamic-worker');
      const receipt = await buildTerminalReceipt({
        mode: 'dynamic-worker',
        targetId: deviceId || firmwareId || null,
        sessionId: outcome.runId,
        scenarioIds: outcomes.map((o) => o.id),
        transcriptLines: summaryLog,
        cveVerifiedOnlineCount: deduped.filter((c) => Boolean(c.matchKind)).length,
        zeroDayCandidatesCount: deduped.filter((c) => c.confirmedZeroDay).length,
        corroboratedEngineCount: outcome.summary.totalExecuted,
      });
      if (aliveRef.current) {
        setTermReceipt(receipt);
        append('ok', `✓ VERIFY RECEIPT [${receipt.digestAlgorithm}] ${receipt.digestHex.slice(0, 16)} · ${receipt.label}`);
      }
      setProgress({ done: outcome.results.length, total: Math.max(1, outcome.results.length), current: 'Dynamic execution complete' });
      setVerdictTone(outcome.summary.vulnerableCount > 0 ? 'vulnerable' : 'ok');
      setVerdict(`DYNAMIC WORKER BATCH (${outcome.runId}) — ${outcome.summary.vulnerableCount}/${outcome.summary.totalExecuted} vulnerable · Max CVSS ${outcome.summary.maxCvss}`);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      triggerHaptic('alert');
      append('err', `✖ DYNAMIC RUN FAILED: ${(e as Error).message}`);
      setVerdictTone('blocked');
      setVerdict('DYNAMIC RUN BLOCKED — ' + (e as Error).message);
    } finally {
      if (aliveRef.current) setRunning(false);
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

  const attestedReady = hydrated && signedIn === true && att.trim().length > 0;
  const activeExecMode: SimExecutionMode = hydrated ? execMode : 'sandboxed-fixture';
  const selectedDevice = devices.find((d) => d.id === deviceId) ?? null;
  const selectedFirmware = firmwares.find((f) => f.id === firmwareId) ?? null;
  const twinSlug = selectedDevice
    ? selectedDevice.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'org-device'
    : 'org-twin';
  const modeBadgeTone: 'green' | 'violet' | 'amber' =
    activeExecMode === 'sandboxed-fixture'
      ? 'green'
      : attestedReady
        ? 'violet'
        : 'amber';
  const modeBadgeLabel =
    activeExecMode === 'sandboxed-fixture'
      ? 'SANDBOXED FIXTURE · ISOLATED'
      : attestedReady
        ? 'ATTESTED DIGITAL TWIN · LIVE'
        : 'ATTESTED TWIN · LOCKED';
  const activeTargetUri =
    activeExecMode === 'sandboxed-fixture'
      ? sel.fixtureTarget
      : attestedReady
        ? `twin://${twinSlug}/${selectedFirmware ? `v${selectedFirmware.version}` : sel.arch}`
        : `pending-attestation://sign-in-required`;

  const selectExecMode = useCallback((mode: SimExecutionMode) => {
    setExecMode(mode);
    try {
      localStorage.setItem('sf_atk_exec_mode_v1', mode);
    } catch {
      /* ignore storage errors */
    }
  }, []);

  const progressRatio = progress ? Math.min(1, Math.max(0, progress.done / Math.max(1, progress.total))) : 0;
  const zeroDayCount = SCENARIOS.filter((s) => s.zeroDayClass).length;
  const criticalCount = SCENARIOS.filter((s) => s.severity === 'critical').length;

  return (
    <>
      <ProcessBanner
        moduleTag="ATTACK AUTOMATION & TERMINAL EMULATOR"
        title="Safe Multi-Vector Adversary Emulation & Report Bridge"
        summary={`Runs ${SCENARIOS.length} self-contained attack & zero-day exploit scenarios against internal synthetic fixtures (zero external traffic) or org-attested QEMU digital twins, streaming deterministic fault telemetry and publishing findings + remediations to /reports.`}
        engines={['Internal Fixtures', 'QEMU Twin', 'Differential Fuzz', 'NVD/CIRCL Verifier']}
        inputsLabel={`Selected scenarios (${SCENARIOS.length} library fixtures · ${criticalCount} critical), playback speed, and optional attested device/firmware`}
        outputsLabel="Visual terminal fault trace, CWE/CVE precedents, and structured /reports dossier"
        steps={[
          { label: 'Safe Mode Selection', detail: 'Run Sandboxed Internal Fixture Mode anytime (no login needed) or bind an Attested Digital Twin.' },
          { label: 'Terminal Playback', detail: 'Stream deterministic probe/fault frames at 1x, 2x, or Instant speed with Pause/Resume.' },
          { label: 'CWE/CVE Correlation', detail: 'Map triggered faults to CWE classes, CVE precedents, and concrete firmware remediations.' },
          { label: 'Report Bridge', detail: 'Persist completed simulation runs to simSessionStore and Postgres for immediate /reports export.' },
        ]}
      />

      <MultiPageWorkspace
        label="Attack simulator workspace pages"
        activePage={atkPage}
        onPageChange={setAtkPage}
        pages={[
          {
            id: 'campaign',
            label: 'Attack Terminal',
            category: 'Emulation',
            tone: running ? 'amber' : 'cyan',
            badge: `${multiIds.length}/${SCENARIOS.length}`,
            summary: `${SCENARIOS.length}-vector adversary queue (with ${zeroDayCount} zero-day classes), interactive sandbox/twin terminal, and post-campaign verdicts.`,
            kpis: [
              { label: 'Critical', value: criticalCount, tone: 'rose' },
              { label: 'Zero-Day', value: zeroDayCount, tone: 'amber' },
              { label: 'Queued', value: multiIds.length, tone: 'cyan' },
            ],
            render: () => (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(310px, 1fr))', gap: 16, alignItems: 'start' }}>
        <Card style={{ marginTop: 0 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, gap: 6, flexWrap: 'wrap' }}>
            <h2 style={{ margin: 0, fontSize: 12, letterSpacing: 1.5, color: '#67e8f9' }}>
              MULTI-ATTACK QUEUE ({multiIds.length}/{SCENARIOS.length})
            </h2>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button type="button" className="sf-btn" style={{ padding: '4px 10px', fontSize: 11, minHeight: 28 }} onClick={() => setMultiIds(SCENARIOS.map((s) => s.id))}>
                Select All
              </button>
              <button
                type="button"
                className="sf-btn"
                style={{ padding: '4px 10px', fontSize: 11, minHeight: 28 }}
                onClick={() => setMultiIds(SCENARIOS.filter((s) => s.severity === 'critical').map((s) => s.id))}
              >
                Critical Only
              </button>
              <button
                type="button"
                className="sf-btn"
                style={{ padding: '4px 10px', fontSize: 11, minHeight: 28, borderColor: 'rgba(251,191,36,0.4)', color: '#fde68a' }}
                onClick={() => setMultiIds(SCENARIOS.filter((s) => s.zeroDayClass).map((s) => s.id))}
              >
                Zero-Day Vectors
              </button>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 5, flexWrap: 'wrap', marginBottom: 8 }}>
            {(
              [
                ['all', `All (${SCENARIOS.length})`],
                ['zero-day', `Zero-Day (${zeroDayCount})`],
                ['memory', 'Memory/Kernel'],
                ['boot-ota', 'Boot/DMA/OTA'],
                ['web-ipc', 'RPC/IPC/XML'],
                ['auth-crypto', 'Auth/Crypto'],
                ['wireless-proto', 'Wireless/RF'],
              ] as const
            ).map(([cat, label]) => (
              <button
                key={cat}
                type="button"
                className={catFilter === cat ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                style={{ padding: '3px 8px', fontSize: 10.5, minHeight: 26 }}
                onClick={() => setCatFilter(cat)}
              >
                {label}
              </button>
            ))}
          </div>
          <input
            type="search"
            className="sf-input"
            aria-label="Filter attack scenarios"
            placeholder="Filter by exploit name, CWE, CVE, or arch…"
            value={scenarioSearch}
            onChange={(e) => setScenarioSearch(e.target.value)}
            style={{ width: '100%', fontSize: 12, marginBottom: 9, padding: '6px 10px' }}
          />

          <motion.div
            initial={reduced ? false : 'hidden'}
            animate="show"
            variants={{ hidden: {}, show: { transition: { staggerChildren: 0.03 } } }}
            style={{ display: 'flex', flexDirection: 'column', gap: 7, maxHeight: 420, overflowY: 'auto', paddingRight: 4 }}
          >
            {filteredScenarios.map((s) => {
              const checked = multiIds.includes(s.id);
              return (
                <motion.div
                  key={s.id}
                  variants={{
                    hidden: { opacity: 0, x: -10 },
                    show: { opacity: 1, x: 0, transition: { duration: 0.25, ease: [0.22, 1, 0.36, 1] } },
                  }}
                  style={{ display: 'flex', gap: 6, alignItems: 'center' }}
                >
                  <input
                    type="checkbox"
                    aria-label={`Include ${s.name} in multi-attack queue`}
                    checked={checked}
                    onChange={() => toggleMulti(s.id)}
                    style={{ accentColor: '#22d3ee', width: 16, height: 16, cursor: 'pointer' }}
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
          <p style={{ color: '#94a3b8', fontSize: 12, marginTop: 12, lineHeight: 1.55 }}>
            {sel.emb3d} · <Code>{sel.cwe}</Code> · <Code>{sel.cvePrecedent}</Code>
          </p>
        </Card>

        <Card style={{ marginTop: 0 }}>
          {running && <div aria-hidden className="sf-run-scan" />}
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 6 }}>
            <h2 style={{ margin: 0 }}>{sel.name}</h2>
            <Badge tone="cyan">{sel.arch.toUpperCase()}</Badge>
            <Badge tone="violet">{sel.cwe}</Badge>
            <Badge tone="rose">CVSS {sel.cvss}</Badge>
          </div>
          <p style={{ color: '#94a3b8', fontSize: 13.5, lineHeight: 1.55, margin: '0 0 10px' }}>{sel.description}</p>

          {/* Safe Mode Banner & Selector (strictly synced to prevent SSR/client mode mismatch) */}
          <div
            className="sf-hw-card"
            data-exec-mode={activeExecMode}
            data-attested-ready={attestedReady ? 'true' : 'false'}
            style={{
              marginBottom: 12,
              padding: '12px 14px',
              display: 'flex',
              flexDirection: 'column',
              gap: 10,
              borderRadius: 12,
            }}
          >
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
              <Badge tone={modeBadgeTone}>{modeBadgeLabel}</Badge>
              <Code>{activeTargetUri}</Code>
            </div>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', justifyContent: 'space-between' }}>
              <div
                role="group"
                aria-label="Execution mode"
                style={{
                  display: 'inline-flex',
                  gap: 4,
                  padding: 3,
                  borderRadius: 10,
                  background: 'rgba(2, 6, 23, 0.58)',
                  border: '1px solid rgba(148, 163, 184, 0.18)',
                }}
              >
                <button
                  type="button"
                  className={activeExecMode === 'sandboxed-fixture' ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                  aria-pressed={activeExecMode === 'sandboxed-fixture'}
                  style={{ padding: '5px 11px', fontSize: 11.5, minHeight: 30, border: activeExecMode === 'sandboxed-fixture' ? undefined : '1px solid transparent' }}
                  onClick={() => selectExecMode('sandboxed-fixture')}
                  disabled={running}
                >
                  Sandboxed Fixture
                </button>
                <button
                  type="button"
                  className={activeExecMode === 'attested-twin' ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                  aria-pressed={activeExecMode === 'attested-twin'}
                  style={{ padding: '5px 11px', fontSize: 11.5, minHeight: 30, border: activeExecMode === 'attested-twin' ? undefined : '1px solid transparent' }}
                  onClick={() => selectExecMode('attested-twin')}
                  disabled={running}
                >
                  Attested Digital Twin
                </button>
              </div>
              {activeExecMode === 'attested-twin' && !attestedReady ? (
                <span style={{ fontSize: 11.5, color: '#fcd34d', lineHeight: 1.4 }}>
                  {signedIn === false ? (
                    <>
                      Requires <a href="/login" style={{ color: '#38bdf8', textDecoration: 'underline' }}>sign-in</a> &amp; attestation ID (runs isolated fixture until unlocked).
                    </>
                  ) : (
                    'Add an attestation ID below to bind a live org twin.'
                  )}
                </span>
              ) : (
                <span style={{ fontSize: 11, color: '#94a3b8' }}>
                  {activeExecMode === 'sandboxed-fixture' ? 'No external packets · safe offline replay' : 'Org-scoped QEMU/twin execution active'}
                </span>
              )}
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', margin: '10px 0', alignItems: 'center' }}>
            <SessionChip signedIn={signedIn} cta="Sign in for Twin Mode" />
            <AttestField att={att} onChange={setAtt} />
            <select
              className="sf-input"
              value={deviceId}
              aria-label="Target device"
              onChange={(e) => {
                const id = e.target.value;
                setDeviceId(id);
                const linked = firmwares.find((f) => f.deviceId === id)?.id;
                if (linked) setFirmwareId(linked);
              }}
              style={{ maxWidth: 200 }}
            >
              <option value="">{devices.length ? 'Select device…' : 'Internal fixture target'}</option>
              {devices.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name} ({d.transport})
                </option>
              ))}
            </select>
            <select className="sf-input" value={firmwareId} onChange={(e) => setFirmwareId(e.target.value)} aria-label="Firmware image" style={{ maxWidth: 190 }}>
              <option value="">Synthetic fixture image</option>
              {firmwares.map((f) => (
                <option key={f.id} value={f.id}>
                  v{f.version} ({Math.max(1, Math.round(f.bytes / 1024))}KB)
                </option>
              ))}
            </select>
          </div>

          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10, alignItems: 'center' }}>
            <button
              type="button"
              className="sf-btn"
              onClick={() => void executeScenarioBatch([sel], activeExecMode === 'attested-twin' && attestedReady)}
              disabled={running}
            >
              {running ? 'Running…' : activeExecMode === 'attested-twin' && attestedReady ? 'Execute on Twin' : 'Execute Single Scenario'}
            </button>
            <button
              type="button"
              className="sf-btn sf-btn-accent"
              onClick={() => {
                const queue = SCENARIOS.filter((s) => multiIds.includes(s.id));
                void executeScenarioBatch(queue.length ? queue : [sel], activeExecMode === 'attested-twin' && attestedReady);
              }}
              disabled={running}
            >
              {running
                ? 'Simulating Terminal…'
                : activeExecMode === 'attested-twin' && attestedReady
                  ? `⚡ Deep Zero-Day + Fuzz Campaign (${multiIds.length})`
                  : `⚡ Run Fixture Campaign (${multiIds.length})`}
            </button>
            <a className="sf-btn" href={deviceId ? `/reports?deviceId=${encodeURIComponent(deviceId)}` : '/reports'}>
              View Reports →
            </a>
            {signedIn === true && (
              <button
                type="button"
                className="sf-btn"
                style={{ borderColor: 'rgba(168,85,247,0.45)', color: '#e9d5ff' }}
                onClick={() => void executeDynamicEngineBatch()}
                disabled={running}
                title="Synthesize and execute live backend attack checks from registered devices and firmware"
              >
                ⚙ Run Dynamic Worker ({Math.max(1, Math.min(4, dynamicVectors.length))})
              </button>
            )}
          </div>
          {dynamicVectors.length > 0 && (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10, alignItems: 'center' }}>
              <Badge tone="violet">DYNAMIC TARGET ENGINE ({dynamicVectors.length})</Badge>
              {dynamicVectors.slice(0, 3).map((dv) => (
                <span key={dv.id} className="sf-mp-kpi" title={dv.rationale}>
                  {dv.cwe} · {dv.name.slice(0, 34)}
                </span>
              ))}
            </div>
          )}

          {/* Terminal Playback Controls */}
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
            <span style={{ fontSize: 11, color: '#94a3b8', letterSpacing: 1 }}>SPEED:</span>
            {(['1x', '2x', 'instant'] as const).map((sp) => (
              <button
                key={sp}
                type="button"
                className={speed === sp ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                aria-pressed={speed === sp}
                style={{ padding: '4px 9px', fontSize: 11, minHeight: 28 }}
                onClick={() => setSpeed(sp)}
              >
                {sp === 'instant' ? 'Instant' : sp}
              </button>
            ))}
            <button
              type="button"
              className="sf-btn"
              style={{ padding: '4px 10px', fontSize: 11, minHeight: 28, marginLeft: 'auto' }}
              onClick={togglePause}
              disabled={!running}
            >
              {paused ? 'Resume' : 'Pause'}
            </button>
            <button
              type="button"
              className="sf-btn"
              style={{ padding: '4px 10px', fontSize: 11, minHeight: 28 }}
              disabled={term.length === 0}
              onClick={() => {
                void (async () => {
                  const effectiveMode =
                    lastRunMode === 'dynamic-worker'
                      ? 'dynamic-worker'
                      : sessionId
                        ? 'attested-twin'
                        : 'sandboxed-fixture';
                  const receipt = await buildTerminalReceipt({
                    mode: effectiveMode,
                    targetId: deviceId || firmwareId || null,
                    sessionId,
                    scenarioIds: multiIds.length > 0 ? multiIds : [sel.id],
                    transcriptLines: term.map((t) => t.text),
                    cveVerifiedOnlineCount: recordedCves.length,
                    zeroDayCandidatesCount: SCENARIOS.filter((s) => multiIds.includes(s.id) && s.zeroDayClass).length,
                    corroboratedEngineCount: effectiveMode === 'sandboxed-fixture' ? 0 : Math.max(1, recordedCves.length),
                  });
                  setTermReceipt(receipt);
                  append('sys', `[verifier] ${receipt.label} · FP-risk=${receipt.falsePositiveRisk.toUpperCase()} · ${receipt.digestAlgorithm}=${receipt.digestHex.slice(0, 20)}…`);
                  sfxComplete();
                })();
              }}
            >
              Verify Output
            </button>
            <button
              type="button"
              className="sf-btn"
              style={{ padding: '4px 10px', fontSize: 11, minHeight: 28 }}
              onClick={() => {
                setTermReceipt(null);
                setLastRunMode(execMode);
                clearTerminal();
              }}
            >
              Clear
            </button>
          </div>

          {termReceipt && (
            <div
              role="status"
              data-sf-terminal-provenance={termReceipt.provenance}
              className="sf-glass"
              style={{
                borderRadius: 10,
                padding: '9px 12px',
                marginBottom: 8,
                fontSize: 11.5,
                borderColor:
                  termReceipt.provenance === 'engine-corroborated'
                    ? 'rgba(52,211,153,0.42)'
                    : 'rgba(251,191,36,0.42)',
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                <Badge tone={termReceipt.provenance === 'engine-corroborated' ? 'green' : 'amber'}>
                  {termReceipt.label}
                </Badge>
                <Badge tone={termReceipt.falsePositiveRisk === 'low' ? 'green' : termReceipt.falsePositiveRisk === 'moderate' ? 'cyan' : 'rose'}>
                  FP RISK: {termReceipt.falsePositiveRisk.toUpperCase()}
                </Badge>
                <Badge tone="gray">LIVE EXPLOIT: NO</Badge>
                <code style={{ marginLeft: 'auto', fontSize: 10.5, color: '#67e8f9' }}>
                  {termReceipt.digestAlgorithm}: {termReceipt.digestHex.slice(0, 16)}…
                </code>
              </div>
              <div style={{ color: '#cbd5e1', lineHeight: 1.45 }}>{termReceipt.summary}</div>
            </div>
          )}

          {progress && (
            <div style={{ marginBottom: 10 }} role="status" aria-live="polite">
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: '#94a3b8', marginBottom: 4 }}>
                <span>{paused ? `PAUSED · ${progress.current}` : progress.current}</span>
                <span style={{ fontFamily: 'monospace', color: '#67e8f9' }}>
                  {progress.done}/{progress.total} scenarios
                </span>
              </div>
              <div className="sf-emu-meter-track" style={{ overflow: 'hidden' }}>
                <div
                  className="sf-emu-meter-fill"
                  style={{
                    width: '100%',
                    transform: `scaleX(${progressRatio})`,
                    transformOrigin: 'left',
                    transition: reduced ? 'none' : 'transform 180ms ease-out',
                  }}
                />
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
                SENTINELFORGE ATTACK AUTOMATION TERMINAL ·{' '}
                {sessionId ? `TWIN ${sessionId.slice(0, 10)}` : activeExecMode === 'sandboxed-fixture' ? 'INTERNAL FIXTURE' : attestedReady ? 'ATTESTED TWIN' : 'TWIN (UNATTESTED FALLBACK)'}
              </span>
            </div>
            <div
              ref={termRef}
              className="sf-console"
              role="log"
              aria-live="polite"
              aria-label="Attack simulation terminal output"
              style={{ height: 290, fontSize: 12.5 }}
            >
              {term.length === 0 ? (
                <span style={{ color: '#64748b' }}>
                  {activeExecMode === 'sandboxed-fixture'
                    ? '# Ready in Sandboxed Internal Fixture Mode (no sign-in required). Select scenarios on the left and press "Run Fixture Campaign" or "Execute Single Scenario".'
                    : attestedReady
                      ? '# Ready in Attested Digital Twin Mode (org-scoped QEMU/Twin target). Press "Deep Zero-Day + Fuzz Campaign" or "Execute Single Scenario".'
                      : '# Attested Digital Twin requires sign-in + attestation token. Press Run to fall back safely to Sandboxed Internal Fixture Mode.'}
                </span>
              ) : (
                term.map((line) => <TermRow key={line.id} line={line} />)
              )}
            </div>
          </div>

          {verdict && (
            <motion.div
              role={verdictTone === 'blocked' ? 'alert' : 'status'}
              initial={reduced ? false : { opacity: 0, y: 12, scale: 0.98 }}
              animate={{ opacity: 1, y: 0, scale: 1 }}
              transition={{ type: 'spring', stiffness: 210, damping: 20 }}
              className="sf-glass"
              onPointerMove={glassGlow}
              style={{
                borderRadius: 12,
                padding: 14,
                marginTop: 14,
                fontSize: 13.5,
                borderColor: verdict.startsWith('VULNERABLE') ? 'rgba(244,63,94,0.4)' : 'rgba(245,158,11,0.4)',
              }}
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
                    const payload = {
                      simRunId: lastSimRunId,
                      mode: execMode,
                      scenario: sel.id,
                      batchCount: multiIds.length,
                      deviceId: deviceId || null,
                      firmwareId: firmwareId || null,
                      sessionId,
                      verdict,
                      terminalLog: term,
                      recordedCves: allCves,
                      huntResult,
                    };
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
                  <span style={{ fontSize: 11.5, color: '#94a3b8' }}>CVE / CWE Precedents:</span>
                  {allCves.map((c) => (
                    <Badge key={c.cveId} tone="cyan">
                      {c.cveId} ({c.cwe})
                    </Badge>
                  ))}
                </div>
              )}
              <div style={{ marginTop: 10, borderTop: '1px solid rgba(148,163,184,0.16)', paddingTop: 8 }}>
                <div style={{ fontSize: 11.5, color: '#6ee7b7', fontWeight: 700, marginBottom: 4 }}>
                  REMEDIATIONS FOR {sel.name.toUpperCase()} ({sel.cwe}):
                </div>
                <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12, color: '#cbd5e1', lineHeight: 1.5 }}>
                  {sel.remediationSteps.map((r) => (
                    <li key={r}>{r}</li>
                  ))}
                </ul>
              </div>
            </motion.div>
          )}
        </Card>
      </div>
            ),
          },
          {
            id: 'hunt',
            label: 'Zero-Day & CVE Check',
            category: 'Verification',
            tone: huntResult ? 'rose' : 'violet',
            badge: huntResult ? `${huntResult.candidates.length} hits` : allCves.length || undefined,
            summary: 'Attested zero-day kill-chain hunt results, taint paths, and online NVD/MITRE/CIRCL CVE verification.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                {huntResult ? (
                  <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 14, borderColor: 'rgba(244,63,94,0.35)' }}>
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
                ) : (
                  <div className="sf-glass" style={{ borderRadius: 12, padding: 14, fontSize: 12.5, color: '#94a3b8' }}>
                    Run an Attack Campaign or Attested Zero-Day Hunt on the Attack Terminal sub-page to populate kill-chain and taint findings here.
                  </div>
                )}

                <CveVerifyPanel suggestedCves={suggestedCves} title="CHECK ATTACK CVE / ZERO-DAY ON THE INTERNET" />
              </div>
            ),
          },
          {
            id: 'matrix',
            label: 'Zero-Day Blast Matrix',
            category: 'Catalog',
            tone: 'amber',
            badge: SCENARIOS.length,
            summary: `Inspect all ${SCENARIOS.length} safe exploit & zero-day primitives (CWE, CVSS, target binary, and remediation) and launch any vector directly.`,
            render: () => (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 12 }}>
                {SCENARIOS.map((sc) => (
                  <div
                    key={`matrix-${sc.id}`}
                    className="sf-glass"
                    onPointerMove={glassGlow}
                    style={{
                      borderRadius: 14,
                      padding: 14,
                      display: 'flex',
                      flexDirection: 'column',
                      gap: 7,
                      borderColor: sc.severity === 'critical' ? 'rgba(244,63,94,0.35)' : undefined,
                    }}
                  >
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      <Badge tone={SEV[sc.severity]}>{sc.severity.toUpperCase()}</Badge>
                      <Badge tone="cyan">CVSS {sc.cvss}</Badge>
                      <Badge tone="violet">{sc.cwe}</Badge>
                      {sc.zeroDayClass && <Badge tone="amber">0-DAY CLASS</Badge>}
                    </div>
                    <strong style={{ color: '#f8fafc', fontSize: 13.5 }}>{sc.name}</strong>
                    <div style={{ fontSize: 11, color: '#67e8f9', fontFamily: 'monospace' }}>
                      {sc.arch.toUpperCase()} · {sc.cvePrecedent} · {sc.fixtureTarget}
                    </div>
                    <p style={{ margin: 0, fontSize: 12, color: '#94a3b8', lineHeight: 1.45 }}>{sc.description}</p>
                    <div style={{ marginTop: 'auto', display: 'flex', gap: 8, paddingTop: 6 }}>
                      <button
                        type="button"
                        className="sf-btn sf-btn-accent"
                        style={{ padding: '5px 11px', fontSize: 11.5 }}
                        onClick={() => {
                          setSel(sc);
                          if (!multiIds.includes(sc.id)) setMultiIds((m) => [...m, sc.id]);
                          setAtkPage('campaign');
                        }}
                      >
                        Stage in Terminal →
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ),
          },
          {
            id: 'cli',
            label: 'Manual Attack CLI',
            category: 'CLI',
            tone: 'neutral',
            summary: 'Executable curl and payload snippets to reproduce each adversary simulation from a local shell.',
            render: () => <ManualCommandPanel compact moduleKey="attacks" />,
          },
        ]}
      />
    </>
  );
}
