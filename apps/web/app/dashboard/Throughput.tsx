'use client';
import { useCallback, useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { Card, Empty } from '../components/ui';
import { apiFetch } from '../lib/auth';
import { sfxPing } from '../audio/sfx';

// ENGINE THROUGHPUT — live engine ledger from /v1/pipeline/metrics plus a real
// control: launch a labeled demo-profile campaign through the pooled engine
// and watch its wall time, fuzz execs/sec and pool mode land here. Attestation
// comes from the same persisted id the emulator/lab/attack panels use (sf_att);
// without it the button explains exactly what's missing instead of failing
// silently. Reduced motion safe.

type RunSummary = {
  runId: string;
  wallMs: number;
  fuzzExecsPerSec: number | null;
  protocolExecs: number | null;
  findingsCount: number;
  poolMode: string;
  finishedAt: string;
};
type Metrics = {
  runs: number;
  avgWallMs: number | null;
  bestFuzzExecsPerSec: number | null;
  poolMode: string | null;
  recent: RunSummary[];
};
type RunDoc = { runId: string; status: 'queued' | 'running' | 'done' | 'failed'; metrics?: Metrics['recent'][number] & Record<string, unknown>; findingsCount?: number; error?: string };

const fmtRate = (v: number | null) => (v == null ? '—' : v >= 1000 ? `${(v / 1000).toFixed(1)}k/s` : `${v}/s`);

export default function Throughput() {
  const reduced = useSafeReducedMotion();
  const [m, setM] = useState<Metrics | null>(null);
  const [firmwares, setFirmwares] = useState<{ id: string; version: string; bytes: number }[]>([]);
  const [selectedFw, setSelectedFw] = useState('');
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState(false);
  const [liveRun, setLiveRun] = useState<{ id: string; status: string; wallMs?: number } | null>(null);
  const aliveRef = useRef(true);
  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  const load = useCallback(async () => {
    try {
      const [mr, fr] = await Promise.all([apiFetch('/v1/pipeline/metrics'), apiFetch('/v1/firmware')]);
      if (mr.ok && aliveRef.current) setM(await mr.json());
      if (fr.ok && aliveRef.current) {
        const fj = (await fr.json()) as { firmware?: { id: string; version: string; bytes: number }[] };
        const list = fj.firmware ?? [];
        setFirmwares(list);
        setSelectedFw((cur) => cur || list[0]?.id || '');
      }
    } catch {
      /* API unreachable or offline — leave metrics empty until restored */
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const runEngine = async () => {
    if (!selectedFw) {
      setNote('Upload a real firmware image above first — demo profile is disabled in the UI.');
      return;
    }
    setBusy(true);
    setNote('');
    try {
      const tok = await apiFetch('/v1/pipeline/runs', {
        method: 'POST',
        headers: { 'x-attestation-id': localStorage.getItem('sf_att') ?? '' },
        body: JSON.stringify({ firmwareId: selectedFw }),
      });
      if (tok.status === 403) {
        setNote('Needs an attestation id — register a device at /devices first (every run is attributed).');
        return;
      }
      if (!tok.ok) throw new Error(`queue HTTP ${tok.status}`);
      const { runId } = (await tok.json()) as { runId: string };
      setLiveRun({ id: runId.slice(0, 8), status: 'queued' });
      // poll the run doc — the engine is executing in-process
      for (let i = 0; i < 60; i++) {
        await new Promise((res) => setTimeout(res, 300));
        if (!aliveRef.current) return;
        const g = await apiFetch(`/v1/pipeline/runs/${runId}`);
        if (!aliveRef.current) return;
        if (!g.ok) continue;
        const doc = (await g.json()) as RunDoc;
        if (!aliveRef.current) return;
        if (doc.status === 'done' || doc.status === 'failed') {
          const wall = typeof doc.metrics?.wallMs === 'number' ? doc.metrics.wallMs : undefined;
          setLiveRun({ id: runId.slice(0, 8), status: doc.status, wallMs: wall });
          if (doc.status === 'done') sfxPing(0.034); // sonar ping — the run surfaced
          break;
        }
        setLiveRun({ id: runId.slice(0, 8), status: doc.status });
      }
      if (aliveRef.current) await load();
    } catch (e) {
      if (aliveRef.current) setNote((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const poolChip = m?.poolMode ?? null;
  return (
    <Card style={{ marginTop: 0 }}>
      <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 12 }}>
        <h3 style={{ margin: 0, fontSize: 14, letterSpacing: 2, color: '#22d3ee', flex: 1 }}>ENGINE THROUGHPUT</h3>
        {poolChip && (
          <span
            style={{
              fontSize: 10,
              letterSpacing: 1.5,
              fontFamily: 'ui-monospace, monospace',
              color: poolChip === 'threads' ? '#6ee7b7' : '#94a3b8',
              border: `1px solid ${poolChip === 'threads' ? 'rgba(110,231,183,0.35)' : 'rgba(148,163,184,0.3)'}`,
              borderRadius: 999,
              padding: '3px 9px',
              background: poolChip === 'threads' ? 'rgba(110,231,183,0.08)' : 'rgba(148,163,184,0.08)',
            }}
            title={poolChip === 'threads' ? 'CPU stages run on worker threads' : 'CPU stages ran in-thread (fallback)'}
          >
            POOL: {poolChip.toUpperCase()}
          </span>
        )}
        {firmwares.length > 0 && (
          <select
            value={selectedFw}
            onChange={(e) => setSelectedFw(e.target.value)}
            aria-label="Uploaded firmware target"
            style={{ background: '#0f172a', color: '#e2e8f0', border: '1px solid rgba(148,163,184,0.28)', borderRadius: 8, padding: '6px 10px', fontSize: 12 }}
          >
            {firmwares.map((f) => (
              <option key={f.id} value={f.id}>
                {f.version} ({Math.round(f.bytes / 1024)} KB)
              </option>
            ))}
          </select>
        )}
        <button
          className="sf-btn sf-btn-accent"
          style={{ fontSize: 11, padding: '7px 14px', letterSpacing: 1.5 }}
          onClick={runEngine}
          disabled={busy || firmwares.length === 0}
        >
          {busy ? 'RUNNING…' : 'RE-RUN FIRMWARE'}
        </button>
      </div>

      {m == null || m.runs === 0 ? (
        <Empty title="No firmware pipeline runs yet" hint="Upload a real firmware image above to measure worker pool throughput." />
      ) : (
        <>
          <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
            {(
              [
                { label: 'RUNS', v: String(m.runs) },
                { label: 'AVG WALL', v: m.avgWallMs != null ? `${Math.round(m.avgWallMs)}ms` : '—' },
                { label: 'BEST FUZZ RATE', v: fmtRate(m.bestFuzzExecsPerSec) },
              ] as const
            ).map((s) => (
              <motion.div
                key={s.label}
                initial={reduced ? false : { opacity: 0, y: 10 }}
                animate={{ opacity: 1, y: 0 }}
                transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
                style={{ flex: '1 1 120px', border: '1px solid rgba(148,163,184,0.14)', borderRadius: 10, padding: '10px 12px', background: 'rgba(15,23,42,0.45)' }}
              >
                <div style={{ fontSize: 9.5, letterSpacing: 2, color: '#64748b', marginBottom: 4 }}>{s.label}</div>
                <div style={{ fontSize: 20, fontWeight: 800, color: '#fff', fontFamily: 'ui-monospace, monospace' }}>{s.v}</div>
              </motion.div>
            ))}
          </div>
          {liveRun && (
            <p style={{ fontSize: 12, color: liveRun.status === 'done' ? '#6ee7b7' : liveRun.status === 'failed' ? '#f87171' : '#7dd3fc', fontFamily: 'ui-monospace, monospace', margin: '0 0 8px' }}>
              {liveRun.status === 'done'
                ? `run ${liveRun.id} done — wall ${liveRun.wallMs != null ? Math.round(liveRun.wallMs) + 'ms' : 'n/a'}`
                : liveRun.status === 'failed'
                  ? `run ${liveRun.id} failed — see the run doc for the error`
                  : `run ${liveRun.id}: ${liveRun.status}…`}
            </p>
          )}
          {note && <p style={{ fontSize: 12, color: '#fcd34d', margin: '0 0 8px' }}>{note}</p>}
          <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
            {m.recent.map((r, i) => (
              <motion.div
                key={r.runId}
                initial={reduced ? false : { opacity: 0, x: -10 }}
                animate={{ opacity: 1, x: 0 }}
                transition={reduced ? undefined : { delay: 0.05 * Math.min(i, 8), duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
                style={{ display: 'flex', gap: 10, alignItems: 'center', fontSize: 12, fontFamily: 'ui-monospace, monospace', color: '#94a3b8', padding: '7px 10px', borderRadius: 8, background: 'rgba(148,163,184,0.05)' }}
              >
                <span style={{ color: '#22d3ee' }}>{r.runId.slice(0, 8)}</span>
                <span style={{ flex: 1 }}>
                  {Math.round(r.wallMs)}ms · {fmtRate(r.fuzzExecsPerSec)} · {r.findingsCount} findings
                </span>
                <span>{r.poolMode}</span>
              </motion.div>
            ))}
          </div>
        </>
      )}
    </Card>
  );
}
