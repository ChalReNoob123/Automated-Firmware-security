'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { Badge, Card, Empty, Stat, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import { CountUp, Tilt } from '../motionKit';
import { apiFetch, getAccess, API_URL } from '../lib/auth';
import { fetchDynamicPostureAdvisor, type DynamicAdvisorSnapshot } from '../lib/dynamicWorkspaceAdvisor';
import { priority } from '../lib/scoring';
import { sfxBlip, sfxPing } from '../audio/sfx';
import BlenderUiElement from '../components/BlenderUiElement';
import Interactive3DModelStage from '../components/Interactive3DModelStage';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import FirmwareIntake from '../FirmwareIntake';
import Throughput from './Throughput';

// Fleet dashboard: findings queue health, confidence mix, priority trend,
// engine coverage, recent activity — all from live API data (findings,
// capabilities, modules, audit); empty fleets render an explicit empty state.
//
// Round 27 (data-viz motion pass): every chart now lands with choreography —
// donut arcs sweep into place with one console tick each, the trend line
// draws under a scan head and ends in a live beacon, engine bars stagger in
// with count-ups and a periodic sheen, and the ledger rows cascade. Sound is
// programmatic (sfx no-ops while audio is off) and everything is gated on
// prefers-reduced-motion.

const EASE = [0.22, 1, 0.36, 1] as const;
const CONF_COLOR: Record<string, string> = { Confirmed: '#6ee7b7', Likely: '#fcd34d', Unconfirmed: '#94a3b8' };

type Finding = {
  id: string;
  title: string;
  emb3d: string | null;
  cvss_v4: number | null;
  epss: number | null;
  ssvc: string | null;
  confidence: 'Confirmed' | 'Likely' | 'Unconfirmed';
  corroborating_engines: string[];
  why_flagged: string | null;
  snapshot_ref: string | null;
  created_at: string;
  priority?: number | null; // engine-computed by the API (workers priorityOf)
};

function Donut({ parts }: { parts: { label: string; value: number; color: string }[] }) {
  const reduced = useSafeReducedMotion();
  const total = Math.max(1, parts.reduce((a, p) => a + p.value, 0));
  const realTotal = parts.reduce((a, p) => a + p.value, 0);
  let acc = 0;
  const R = 54;
  const C = 2 * Math.PI * R;
  return (
    <div style={{ display: 'flex', gap: 18, alignItems: 'center', flexWrap: 'wrap' }}>
      <motion.div
        initial={reduced ? false : { opacity: 0, scale: 0.85 }}
        animate={{ opacity: 1, scale: 1 }}
        transition={{ duration: 0.55, ease: EASE }}
        className="sf-telemetry-3d-donut"
        style={{ width: 152, height: 152 }}
      >
        <div className="sf-telemetry-3d-donut-ring" aria-hidden />
        <div style={{ width: 140, height: 140, position: 'relative', transform: 'translateZ(18px)' }}>
          <svg width="140" height="140" viewBox="0 0 140 140">
            {/* slow dotted scan orbit — the ring the arcs live inside (70s/turn) */}
            <motion.g
              animate={reduced ? undefined : { rotate: 360 }}
              transition={reduced ? undefined : { duration: 70, ease: 'linear', repeat: Infinity }}
              style={{ transformOrigin: '70px 70px' }}
            >
              <circle cx="70" cy="70" r={R + 14} fill="none" stroke="rgba(148,163,184,0.25)" strokeWidth="1" strokeDasharray="2 9" />
            </motion.g>
            <circle cx="70" cy="70" r={R} fill="none" stroke="rgba(255,255,255,0.07)" strokeWidth="16" />
            {parts.map((p, i) => {
              const frac = p.value / total;
              const arcCommon = {
                cx: '70',
                cy: '70',
                r: R,
                fill: 'none',
                stroke: p.color,
                strokeWidth: 16,
                strokeLinecap: 'butt' as const,
                transform: 'rotate(-90 70 70)',
              };
              const el = reduced ? (
                <circle key={p.label} {...arcCommon} strokeDasharray={`${frac * C} ${C}`} strokeDashoffset={-acc * C} />
              ) : (
                <motion.circle
                  key={p.label}
                  {...arcCommon}
                  initial={{ opacity: 0, pathLength: 0, pathOffset: acc }}
                  animate={{ opacity: 1, pathLength: frac, pathOffset: acc }}
                  transition={{
                    delay: 0.24 + i * 0.18,
                    duration: 0.75,
                    ease: EASE,
                    // one console tick as each arc lands (no-op with audio off)
                    onComplete: () => {
                      if (p.value > 0) sfxBlip(560 + i * 170, (560 + i * 170) * 1.4, 0.05, 0.02);
                    },
                  }}
                />
              );
              acc += frac;
              return el;
            })}
          </svg>
          {/* center total as HTML overlay — SVG <text> can't host the CountUp span */}
          <div style={{ position: 'absolute', inset: 0, display: 'flex', alignItems: 'center', justifyContent: 'center', pointerEvents: 'none' }}>
            <span className="sf-gradient-text" style={{ fontSize: 26, fontWeight: 800, letterSpacing: -0.5 }}>
              <CountUp to={realTotal} duration={1.1} />
            </span>
          </div>
        </div>
      </motion.div>
      <motion.div
        initial="hidden"
        animate="show"
        variants={{ hidden: {}, show: { transition: { staggerChildren: 0.09, delayChildren: 0.5 } } }}
        style={{ display: 'flex', flexDirection: 'column', gap: 6 }}
      >
        {parts.map((p) => (
          <motion.div
            key={p.label}
            variants={{
              hidden: { opacity: 0, x: 16 },
              show: { opacity: 1, x: 0, transition: { duration: 0.45, ease: EASE } },
            }}
            style={{ fontSize: 13, color: '#cbd5e1', display: 'flex', gap: 8, alignItems: 'center' }}
          >
            <span style={{ width: 10, height: 10, borderRadius: 3, background: p.color }} /> {p.label} <b style={{ color: '#fff' }}>{p.value}</b>
          </motion.div>
        ))}
      </motion.div>
    </div>
  );
}

function Trend({ values }: { values: number[] }) {
  const reduced = useSafeReducedMotion();
  const W = 560;
  const H = 120;
  const max = Math.max(1, ...values);
  const xs = values.map((_, i) => (i / Math.max(1, values.length - 1)) * W);
  const ys = values.map((v) => H - 8 - (v / max) * (H - 24));
  const pts = values.map((v, i) => `${xs[i]},${ys[i]}`).join(' ');
  const lastX = xs[xs.length - 1] ?? 0;
  const lastY = ys[ys.length - 1] ?? H - 8;
  // markers only pay off on a readable number of points
  const showMarkers = values.length > 1 && values.length <= 40;
  return (
    <div className="sf-telemetry-3d-frame">
      <div className="sf-telemetry-3d-grid" aria-hidden />
      <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" style={{ display: 'block', position: 'relative', zIndex: 1 }}>
      <defs>
        <linearGradient id="sf-trend-grad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.45" />
          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.02" />
        </linearGradient>
        <linearGradient id="sf-scan-core" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0" />
          <stop offset="60%" stopColor="#a5f3fc" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#ffffff" stopOpacity="1" />
        </linearGradient>
        <linearGradient id="sf-scan-halo" x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0" />
          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.14" />
        </linearGradient>
      </defs>
      {[0.25, 0.5, 0.75].map((f) => (
        <line key={f} x1="0" x2={W} y1={H * f} y2={H * f} stroke="rgba(255,255,255,0.06)" strokeWidth="1" />
      ))}
      {/* area fades in behind, then the line draws itself left→right */}
      <motion.polygon
        points={`0,${H} ${pts} ${W},${H}`}
        fill={`url(#sf-trend-grad)`}
        initial={reduced ? false : { opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 0.65, duration: 0.9 }}
      />
      <motion.polyline
        points={pts}
        fill="none"
        stroke="#22d3ee"
        strokeWidth="2.5"
        strokeLinejoin="round"
        strokeLinecap="round"
        initial={reduced ? false : { pathLength: 0, opacity: 0 }}
        animate={{ pathLength: 1, opacity: 1 }}
        transition={{ duration: 1.35, ease: 'easeOut' }}
      />
      {/* scan head: a vertical light column sweeps left→right in sync with the draw */}
      {!reduced && (
        <motion.g
          initial={{ x: -8, opacity: 1 }}
          animate={{ x: W + 6, opacity: [1, 1, 0] }}
          transition={{ duration: 1.35, ease: 'easeOut', times: [0, 0.94, 1] }}
        >
          <rect x={-9} y={0} width={11} height={H} fill="url(#sf-scan-halo)" />
          <rect x={-1} y={0} width={2.5} height={H} fill="url(#sf-scan-core)" />
        </motion.g>
      )}
      {/* data-point markers pop in after the draw (small queues only) */}
      {showMarkers &&
        xs.map((x, i) => (
          <motion.circle
            key={i}
            cx={x}
            cy={ys[i]}
            r={2.4}
            fill="#67e8f9"
            initial={reduced ? false : { opacity: 0, scale: 0.4 }}
            animate={{ opacity: 1, scale: 1 }}
            transition={reduced ? undefined : { delay: 1.4 + i * 0.035, duration: 0.3, ease: EASE }}
            style={{ transformOrigin: `${x}px ${ys[i]}px` }}
          />
        ))}
      {/* end beacon: the "this is now" dot pulses forever at the newest point */}
      <motion.circle
        cx={lastX}
        cy={lastY}
        r={3.2}
        fill="#22d3ee"
        initial={reduced ? false : { opacity: 0 }}
        animate={{ opacity: 1 }}
        transition={{ delay: 1.4, duration: 0.3 }}
      />
      {!reduced && (
        <motion.circle
          cx={lastX}
          cy={lastY}
          r={4.5}
          fill="none"
          stroke="#22d3ee"
          strokeWidth="1.4"
          initial={{ opacity: 0 }}
          animate={{ opacity: [0, 0.7, 0.1], scale: [0.5, 1.6, 2.4] }}
          transition={{ delay: 1.6, duration: 1.9, repeat: Infinity, ease: 'easeOut' }}
          style={{ transformOrigin: `${lastX}px ${lastY}px` }}
        />
      )}
    </svg>
    </div>
  );
}

function Bars({ items }: { items: { label: string; value: number }[] }) {
  const reduced = useSafeReducedMotion();
  const max = Math.max(1, ...items.map((i) => i.value));
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
      {items.map((it, i) => (
        <motion.div
          key={it.label}
          initial={reduced ? false : { opacity: 0, x: -12 }}
          animate={{ opacity: 1, x: 0 }}
          transition={reduced ? undefined : { delay: 0.12 + i * 0.07, duration: 0.45, ease: EASE }}
          whileHover={reduced ? undefined : { x: 3 }}
        >
          <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12.5, marginBottom: 4 }}>
            <span style={{ color: '#cbd5e1', fontFamily: 'monospace' }}>{it.label}</span>
            <b style={{ color: '#fff' }}>
              <CountUp to={it.value} duration={0.9} />
            </b>
          </div>
          <div style={{ height: 8, borderRadius: 4, background: 'rgba(255,255,255,0.07)', overflow: 'hidden' }}>
            <motion.div
              initial={reduced ? false : { scaleX: 0 }}
              animate={{ scaleX: it.value / max }}
              transition={
                reduced
                  ? undefined
                  : {
                      delay: 0.18 + i * 0.07,
                      duration: 0.8,
                      ease: EASE,
                      // one landing tick per bar, pitch rising down the ranking
                      onComplete: () => sfxBlip(460 + i * 70, (460 + i * 70) * 1.5, 0.045, 0.016),
                    }
              }
              style={{
                transformOrigin: 'left',
                width: '100%',
                height: '100%',
                borderRadius: 4,
                background: 'linear-gradient(90deg,#0891b2,#a855f7)',
                position: 'relative',
                overflow: 'hidden',
              }}
            >
              {!reduced && (
                <motion.span
                  aria-hidden
                  initial={{ x: '-110%' }}
                  animate={{ x: '420%' }}
                  transition={{ delay: 1.2 + i * 0.07, duration: 1.2, ease: 'easeInOut', repeat: Infinity, repeatDelay: 4.5 }}
                  style={{ position: 'absolute', top: 0, bottom: 0, left: 0, width: '28%', background: 'linear-gradient(90deg, transparent, rgba(255,255,255,0.32), transparent)' }}
                />
              )}
            </motion.div>
          </div>
        </motion.div>
      ))}
    </div>
  );
}

export default function Dashboard() {
  const reduced = useSafeReducedMotion();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [orgDevices, setOrgDevices] = useState<{ id: string; name: string; transport: string }[]>([]);
  const [hostCounts, setHostCounts] = useState<{ usb: number; wireless: number } | null>(null);
  const [hostSamples, setHostSamples] = useState<{ id: string; name: string; busKind?: 'usb' | 'wireless'; transport?: string; signal?: string | null }[]>([]);
  const [engines, setEngines] = useState<string[]>([]);
  const [persistence, setPersistence] = useState('');
  const [modules, setModules] = useState<string[]>([]);
  const [posture, setPosture] = useState<{
    tier: string;
    blockedProbes: number;
    siemChainIntact: boolean;
    controls: { id: string; label: string; active: boolean }[];
  } | null>(null);
  const [advisor, setAdvisor] = useState<DynamicAdvisorSnapshot | null>(null);
  const [err, setErr] = useState('');
  const pinged = useRef(false); // the "data landed" ping fires once per mount

  const load = async () => {
    setErr('');
    try {
      const tok = await getAccess();
      if (!tok) {
        setSignedIn(false);
        return;
      }
      setSignedIn(true);
      const [f, caps, mods, sec, devs, hostConn, adv] = await Promise.all([
        apiFetch('/v1/findings?limit=100').then(async (r) => {
          if (!r.ok) throw new Error(`findings HTTP ${r.status}`);
          return r.json();
        }),
        apiFetch('/v1/capabilities').then((r) => r.json()).catch(() => null),
        fetch(`${API_URL}/v1/modules`).then((r) => r.json()).catch(() => null),
        apiFetch('/v1/ops/security-posture').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        apiFetch('/v1/devices').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        apiFetch('/v1/system/connected-devices').then((r) => (r.ok ? r.json() : null)).catch(() => null),
        fetchDynamicPostureAdvisor().catch(() => null),
      ]);
      setFindings(f.findings ?? []);
      setEngines(caps?.engines ?? []);
      setPersistence(caps?.persistence ?? '');
      setModules(mods?.modules ?? []);
      if (sec) setPosture(sec);
      if (devs?.devices) setOrgDevices(devs.devices);
      if (hostConn) {
        if (hostConn.counts) setHostCounts({ usb: hostConn.counts.usb ?? 0, wireless: hostConn.counts.wireless ?? 0 });
        if (Array.isArray(hostConn.devices)) setHostSamples(hostConn.devices.slice(0, 6));
      }
      if (adv) setAdvisor(adv);
      if (!pinged.current) {
        pinged.current = true;
        sfxPing(0.02); // quiet sonar — the console has data (no-op with audio off)
      }
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  useEffect(() => {
    void load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const { counts, avgPrio, top, trend, engineBars } = useMemo(() => {
    const c = { Confirmed: 0, Likely: 0, Unconfirmed: 0 };
    let prioSum = 0;
    const freq = new Map<string, number>();
    for (const f of findings) {
      if (f.confidence === 'Confirmed') c.Confirmed += 1;
      else if (f.confidence === 'Likely') c.Likely += 1;
      else c.Unconfirmed += 1;
      prioSum += priority(f);
      for (const e of f.corroborating_engines) {
        freq.set(e, (freq.get(e) ?? 0) + 1);
      }
    }
    const avg = findings.length ? Math.round(prioSum / findings.length) : 0;
    const topItems = [...findings].sort((a, b) => priority(b) - priority(a)).slice(0, 6);
    // O(N) running cumulative confirmed share from oldest to newest
    let confirmedSoFar = 0;
    const tr = findings.length
      ? findings.map((_, idx) => {
          const f = findings[findings.length - 1 - idx];
          if (f.confidence === 'Confirmed') confirmedSoFar += 1;
          return Math.round((confirmedSoFar / (idx + 1)) * 100);
        })
      : [0];
    const bars = [...freq.entries()].map(([label, value]) => ({ label, value })).sort((a, b) => b.value - a.value).slice(0, 8);
    return { counts: c, avgPrio: avg, top: topItems, trend: tr, engineBars: bars };
  }, [findings]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ProcessBanner
        moduleTag="FLEET CONSENSUS & PRIORITY"
        title="Fleet Consensus, Confidence & Priority Calibration Pipeline"
        summary="Aggregates verified findings across your attested fleet, weights independent engine family corroboration against EPSS/SSVC threat signals, and tracks live hardware and platform security posture."
        engines={['Consensus Gate', 'EPSS + SSVC', 'Engine Coverage', 'Zero-Trust Posture']}
        inputsLabel="Persisted firmware findings, device inventory, capability metrics & SIEM status"
        outputsLabel="Calibrated priority queue (P0–P100), confidence mix & coverage telemetry"
        steps={[
          { label: 'Collect Verdicts', detail: 'Pull scoped findings, connected devices, and active engine capabilities.' },
          { label: 'Corroborate', detail: 'Classify verdicts into Confirmed, Likely, or Unconfirmed by technique family count.' },
          { label: 'Rank Priority', detail: 'Combine confidence base with live EPSS probability and SSVC urgency weights.' },
          { label: 'Surface Ops', detail: 'Link directly into /findings/[id] evidence chains and /telemetry 24/7 posture.' },
        ]}
      />
      {signedIn === false ? (
        <Card style={{ marginTop: 0, textAlign: 'center' }}>
          <p style={{ color: '#94a3b8' }}>Sign in to see your fleet posture.</p>
          <a className="sf-btn sf-btn-accent" href="/login">Sign in</a>
        </Card>
      ) : (
        <MultiPageWorkspace
          label="Dashboard workspace pages"
          defaultPage="overview"
          pages={[
            {
              id: 'overview',
              label: 'Overview & Posture',
              badge: findings.length,
              summary: 'Fleet KPI metrics, Zero-Trust defense posture controls, and SIEM chain status.',
              render: () => (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <motion.div
                    initial={reduced ? false : 'hidden'}
                    animate="show"
                    variants={{ hidden: {}, show: { transition: { staggerChildren: 0.08 } } }}
                    style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}
                  >
                    {(
                      [
                        { label: 'OPEN FINDINGS', v: <CountUp to={findings.length} />, sub: `${counts.Confirmed} confirmed` },
                        { label: 'AVG PRIORITY', v: <CountUp to={avgPrio} />, sub: 'confidence + EPSS weighted' },
                        { label: 'ENGINES ACTIVE', v: engines.length ? <CountUp to={engines.length} /> : '—', sub: persistence || 'probing…' },
                        { label: 'MODULES', v: modules.length ? <CountUp to={modules.length} /> : '—', sub: 'platform surface' },
                      ] as const
                    ).map((s) => (
                      <motion.div
                        key={s.label}
                        variants={{
                          hidden: { opacity: 0, y: 20, scale: 0.97 },
                          show: { opacity: 1, y: 0, scale: 1, transition: { duration: 0.5, ease: [0.22, 1, 0.36, 1] } },
                        }}
                        style={{ flex: '1 1 170px', display: 'flex' }}
                      >
                        <Tilt style={{ flex: 1, borderRadius: 16 }}>
                          <Stat label={s.label} value={s.v} sub={s.sub} />
                        </Tilt>
                      </motion.div>
                    ))}
                  </motion.div>
                  {err && <p role="alert" style={{ color: '#f87171', fontSize: 13 }}>{err}</p>}
                  {posture && (
                    <motion.div
                      initial={reduced ? false : { opacity: 0, y: 12 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ delay: 0.25, duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
                      className="sf-glass"
                      onPointerMove={glassGlow}
                      style={{ borderRadius: 16, padding: '14px 18px', border: '1px solid rgba(52,211,153,0.28)' }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                          <Badge tone="green">SECURITY: {posture.tier.toUpperCase()}</Badge>
                          <span style={{ fontSize: 12.5, color: '#cbd5e1', fontWeight: 600 }}>Zero-Trust Defense Posture</span>
                        </div>
                        <span style={{ fontSize: 11.5, fontFamily: 'monospace', color: '#94a3b8' }}>
                          SIEM Chain: <b style={{ color: posture.siemChainIntact ? '#6ee7b7' : '#f43f5e' }}>{posture.siemChainIntact ? 'INTACT' : 'BROKEN'}</b> · Edge Blocks: <b style={{ color: '#a5f3fc' }}>{posture.blockedProbes}</b>
                        </span>
                      </div>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                        {posture.controls.map((c) => (
                          <span
                            key={c.id}
                            style={{
                              fontSize: 11,
                              padding: '4px 9px',
                              borderRadius: 999,
                              border: `1px solid ${c.active ? 'rgba(52,211,153,0.35)' : 'rgba(251,191,36,0.35)'}`,
                              background: c.active ? 'rgba(16,185,129,0.1)' : 'rgba(245,158,11,0.1)',
                              color: c.active ? '#a7f3d0' : '#fde68a',
                            }}
                          >
                            {c.active ? '✓' : '○'} {c.label}
                          </span>
                        ))}
                      </div>
                    </motion.div>
                  )}
                  {advisor && (
                    <div
                      className="sf-glass"
                      onPointerMove={glassGlow}
                      style={{ borderRadius: 16, padding: '14px 18px', border: '1px solid rgba(56,189,248,0.26)' }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <Badge tone={advisor.readinessScore >= 85 ? 'green' : advisor.readinessScore >= 65 ? 'amber' : 'rose'}>
                            GRADE {advisor.grade} · {advisor.readinessScore}/100
                          </Badge>
                          <strong style={{ fontSize: 13, color: '#f1f5f9' }}>Dynamic Readiness Advisor</strong>
                        </div>
                        <span style={{ fontSize: 11.5, fontFamily: 'var(--font-mono), monospace', color: '#9fb2c9' }}>
                          Devices: {advisor.telemetry.devicesCount} · Unmapped: {advisor.telemetry.unmappedDevices} · Critical: {advisor.telemetry.confirmedCritical}
                        </span>
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(240px, 1fr))', gap: 10 }}>
                        {advisor.recommendations.map((rec) => (
                          <div key={rec.id} className="sf-hw-card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: 6 }}>
                            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                              <strong style={{ fontSize: 12.5, color: '#f8fafc' }}>{rec.title}</strong>
                              <Badge tone={rec.priority === 'critical' ? 'rose' : rec.priority === 'high' ? 'amber' : 'cyan'}>
                                {rec.priority.toUpperCase()}
                              </Badge>
                            </div>
                            <span style={{ fontSize: 12, color: '#cbd5e1', lineHeight: 1.5 }}>{rec.detail}</span>
                            <a href={rec.actionHref} style={{ fontSize: 11.5, color: '#38bdf8', fontWeight: 600, marginTop: 'auto' }}>
                              {rec.actionLabel} →
                            </a>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  <div
                    className="sf-glass"
                    onPointerMove={glassGlow}
                    style={{
                      borderRadius: 16,
                      padding: '14px 18px',
                      border: '1px solid rgba(168,85,247,0.28)',
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      gap: 14,
                      flexWrap: 'wrap',
                    }}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
                      <BlenderUiElement id="shield-beacon" size={64} />
                      <div>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <Badge tone="violet">ML REAL-TIME</Badge>
                          <strong style={{ fontSize: 13.5, color: '#f8fafc' }}>Ensemble Vulnerability Detection &amp; 3D UI Studio</strong>
                        </div>
                        <p style={{ margin: '4px 0 0', fontSize: 12, color: '#94a3b8', maxWidth: 620 }}>
                          Sub-millisecond Logistic Regression + MLP scoring (CV ROC-AUC 0.9946), live SSE alert stream, confusion matrix provenance, and cached glTF 2.0 <code>.glb</code> hardware twins.
                        </p>
                      </div>
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <a href="/ml" className="sf-btn sf-btn-accent" style={{ fontSize: 12, padding: '6px 12px' }}>
                        Open ML Dashboard →
                      </a>
                      <a href="/ml?view=ui-gallery" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }}>
                        3D UI Gallery
                      </a>
                    </div>
                  </div>
                </div>
              ),
            },
            {
              id: 'hardware',
              label: 'Hardware & Twin',
              badge: orgDevices.length + hostSamples.length,
              summary: 'Interactive 3D fleet hardware digital twin stage and connected USB / wireless endpoints.',
              render: () => (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <Interactive3DModelStage compact heading="3D Fleet Hardware Twin Stage" />
                  {/* Live Connected Hardware Matrix (USB + Wireless) */}
                  {signedIn && (
                    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 16, padding: 16 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
                        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                          <span className="sf-signal-dot" />
                          <strong style={{ fontSize: 12.5, letterSpacing: 1.8, color: '#e2e8f0' }}>
                            CONNECTED HARDWARE &amp; WIRELESS TELEMETRY
                          </strong>
                          <Badge tone="cyan">USB: {orgDevices.filter((d) => !['wifi', 'ble', 'zigbee', 'zwave'].includes(d.transport)).length}{hostCounts ? ` (+${hostCounts.usb} host)` : ''}</Badge>
                          <Badge tone="violet">WIRELESS: {orgDevices.filter((d) => ['wifi', 'ble', 'zigbee', 'zwave'].includes(d.transport)).length}{hostCounts ? ` (+${hostCounts.wireless} host)` : ''}</Badge>
                        </div>
                        <div style={{ display: 'flex', gap: 8 }}>
                          <a href="/devices" className="sf-btn" style={{ fontSize: 11.5, padding: '4px 10px' }}>USB / Wireless Matrix →</a>
                          <a href="/lab" className="sf-btn sf-btn-accent" style={{ fontSize: 11.5, padding: '4px 10px' }}>Emulate in Lab →</a>
                        </div>
                      </div>
                      {orgDevices.length === 0 && hostSamples.length === 0 ? (
                        <p style={{ margin: 0, fontSize: 12.5, color: '#64748b' }}>
                          Connect or attest a USB or Wireless target on <a href="/devices" style={{ color: '#22d3ee' }}>/devices</a> to inspect live firmware telemetry in <a href="/lab" style={{ color: '#c084fc' }}>/lab</a>.
                        </p>
                      ) : (
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 8 }}>
                          {orgDevices.slice(0, 4).map((d) => {
                            const wireless = ['wifi', 'ble', 'zigbee', 'zwave'].includes(d.transport);
                            return (
                              <a key={d.id} href={`/lab?deviceId=${encodeURIComponent(d.id)}`} className="sf-hw-card" style={{ textDecoration: 'none', color: 'inherit' }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                  <span className="sf-signal-dot" style={wireless ? { background: '#c084fc', boxShadow: '0 0 10px #c084fc' } : undefined} />
                                  <b style={{ color: '#f8fafc', fontSize: 12.5 }}>{d.name}</b>
                                  <Badge tone={wireless ? 'violet' : 'cyan'}>{d.transport.toUpperCase()}</Badge>
                                </div>
                                <span style={{ fontSize: 11, color: '#94a3b8' }}>Attested target · Open in Device Lab →</span>
                              </a>
                            );
                          })}
                          {hostSamples.slice(0, Math.max(0, 4 - Math.min(4, orgDevices.length))).map((h) => {
                            const wireless = h.busKind === 'wireless' || h.transport === 'wifi' || h.transport === 'ble';
                            return (
                              <a key={h.id} href="/devices" className="sf-hw-card" style={{ textDecoration: 'none', color: 'inherit' }}>
                                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                                  <span className="sf-signal-dot" style={wireless ? { background: '#c084fc', boxShadow: '0 0 10px #c084fc' } : undefined} />
                                  <b style={{ color: '#f8fafc', fontSize: 12.5 }}>{h.name}</b>
                                  <Badge tone={wireless ? 'violet' : 'cyan'}>{(h.transport ?? (wireless ? 'wifi' : 'usb')).toUpperCase()}</Badge>
                                </div>
                                <span style={{ fontSize: 11, color: '#94a3b8' }}>Live host link{h.signal ? ` · ${h.signal}` : ''} · Pair →</span>
                              </a>
                            );
                          })}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              ),
            },
            {
              id: 'throughput',
              label: 'Throughput & Ops',
              summary: 'Pipeline stage throughput telemetry, load balancer status, and 24/7 security self-scanner links.',
              render: () => (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                  <motion.div
                    initial={reduced ? false : { opacity: 0, y: 16 }}
                    animate={{ opacity: 1, y: 0 }}
                    transition={{ delay: 0.15, duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
                  >
                    <Throughput />
                  </motion.div>
                  <div
                    className="sf-glass"
                    onPointerMove={glassGlow}
                    style={{ borderRadius: 14, padding: '12px 16px', display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', justifyContent: 'space-between' }}
                  >
                    <div>
                      <strong style={{ fontSize: 12.5, color: '#f8fafc', display: 'block' }}>
                        Application Load Balancer &amp; 24/7 Security Self-Scanner
                      </strong>
                      <span style={{ fontSize: 12, color: '#94a3b8' }}>
                        Inspect multi-node routing strategies, circuit breakers, and continuous self-audit findings in real time.
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <a className="sf-btn sf-btn-accent" style={{ fontSize: 12, padding: '6px 12px' }} href="/telemetry">
                        Open Load Balancer &amp; 24/7 Self-Scanner →
                      </a>
                      <a className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} href="/intake">Firmware Intake →</a>
                      <a className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} href="/lab">Device Lab →</a>
                      <a className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} href="/attacks">Attack Sim →</a>
                    </div>
                  </div>
                </div>
              ),
            },
            {
              id: 'analytics',
              label: 'Findings & Charts',
              badge: findings.length,
              summary: 'Confidence distribution, confirmed share trend, prioritized queue, and corroborating engine coverage.',
              render: () => (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                  {signedIn && findings.length === 0 && !err && (
                    <Card style={{ marginTop: 0, textAlign: 'center' }}>
                      <Empty
                        title="No firmware findings recorded yet"
                        hint="Upload a real firmware image above or attest a hardware device at /devices to generate live evidence-backed findings."
                      />
                      <div style={{ display: 'flex', gap: 10, justifyContent: 'center', marginTop: 12, flexWrap: 'wrap' }}>
                        <a className="sf-btn sf-btn-accent" href="/devices">Register &amp; Attest Device</a>
                        <a className="sf-btn" href="/lab">Open Device Lab</a>
                      </div>
                    </Card>
                  )}
                  {findings.length > 0 && (
                    <>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
                        <Card style={{ marginTop: 0 }}>
                          <h2 style={{ margin: '0 0 12px', fontSize: 14, letterSpacing: 2, color: '#22d3ee' }}>CONFIDENCE MIX</h2>
                          <Donut
                            parts={[
                              { label: 'Confirmed', value: counts.Confirmed, color: CONF_COLOR.Confirmed },
                              { label: 'Likely', value: counts.Likely, color: CONF_COLOR.Likely },
                              { label: 'Unconfirmed', value: counts.Unconfirmed, color: CONF_COLOR.Unconfirmed },
                            ]}
                          />
                        </Card>
                        <Card style={{ marginTop: 0 }}>
                          <h2 style={{ margin: '0 0 12px', fontSize: 14, letterSpacing: 2, color: '#a855f7' }}>CONFIRMED SHARE TREND</h2>
                          <Trend values={trend} />
                          <p style={{ fontSize: 12, color: '#64748b', margin: '8px 0 0' }}>Share of confirmed findings as the queue grows — consensus health at a glance.</p>
                        </Card>
                      </div>
                      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
                        <Card style={{ marginTop: 0 }}>
                          <h2 style={{ margin: '0 0 12px', fontSize: 14, letterSpacing: 2, color: '#22d3ee' }}>TOP PRIORITY</h2>
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                            {/* round-33: each row opens its evidence chain — the verdict,
                                the engines behind it, and the replayable repro. */}
                            {top.map((f) => (
                              <a
                                key={f.id}
                                href={`/findings/${f.id}`}
                                className="sf-glass"
                                onPointerMove={glassGlow}
                                style={{ borderRadius: 10, padding: '9px 12px', fontSize: 13, display: 'flex', gap: 10, alignItems: 'center', textDecoration: 'none', color: 'inherit' }}
                              >
                                <b style={{ color: '#fff', minWidth: 34 }}>P{priority(f)}</b>
                                <span style={{ flex: 1 }}>{f.title}</span>
                                <Badge tone={f.confidence === 'Confirmed' ? 'green' : f.confidence === 'Likely' ? 'amber' : 'gray'}>{f.confidence.toUpperCase()}</Badge>
                                <span aria-hidden style={{ color: '#22d3ee' }}>›</span>
                              </a>
                            ))}
                          </div>
                        </Card>
                        <Card style={{ marginTop: 0 }}>
                          <h2 style={{ margin: '0 0 12px', fontSize: 14, letterSpacing: 2, color: '#a855f7' }}>ENGINE COVERAGE</h2>
                          {engineBars.length ? <Bars items={engineBars} /> : <Empty title="No corroboration yet" hint="Findings gain engines as pipeline stages run." />}
                        </Card>
                      </div>
                    </>
                  )}
                </div>
              ),
            },
            {
              id: 'intake',
              label: 'Firmware Intake',
              category: 'Ingest',
              tone: 'cyan',
              summary: 'Upload or stream raw firmware binaries (up to 16 MB) under attestation directly into your fleet queue.',
              render: () => <FirmwareIntake embedded />,
            },
          ]}
        />
      )}
    </div>
  );
}
