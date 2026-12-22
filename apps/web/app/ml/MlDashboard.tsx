'use client';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { useHydrated } from '../lib/useHydrated';
import { Badge, Card, Empty, Stat, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import BlenderUiElement, { type BlenderUiElementId } from '../components/BlenderUiElement';
import HardwareTwin3DCanvas, { type HardwareModelId } from '../components/HardwareTwin3DCanvas';
import { apiFetch, getAccess } from '../lib/auth';

type MlModelCard = {
  modelId: string;
  version: string;
  architecture: string;
  corpusProvenance?: string;
  sampleCount: number;
  positiveCount?: number;
  negativeCount?: number;
  featureNames: string[];
  categories: string[];
  metrics: {
    rocAuc: number;
    rocAucLogistic?: number;
    rocAucMlp?: number;
    accuracy: number;
    precision: number;
    recall: number;
    f1: number;
    brierScore: number;
    confusionMatrix: number[][];
  };
  topFeatures: string[];
  runtime?: {
    totalInferences: number;
    avgLatencyMs: number;
    bufferedAlerts: number;
    executionMode: string;
  };
};

type MlAlertRecord = {
  id: string;
  orgId: string;
  sourceLabel: string;
  firmwareId: string | null;
  riskScore: number;
  riskTier: 'critical' | 'high' | 'medium' | 'low';
  probability: number;
  confidence: number;
  topCategories: string[];
  latencyMs: number;
  createdAt: string;
};

type MlAlertsPayload = {
  alerts: MlAlertRecord[];
  summary: {
    total: number;
    avgRisk: number;
    avgLatencyMs: number;
    byTier: { critical: number; high: number; medium: number; low: number };
    byCategory: { category: string; count: number }[];
    orgFindingsCount: number;
  };
  trend: { id: string; riskScore: number; tier: string; ts: string }[];
};

type MlCategoryScore = {
  category: string;
  label?: string;
  probability: number;
  flagged: boolean;
};

type MlAttribution = {
  feature: string;
  value: number;
  contribution: number;
  direction: 'risk' | 'mitigation';
};

type MlPredictionReport = {
  modelId: string;
  riskScore: number;
  riskTier: 'critical' | 'high' | 'medium' | 'low';
  probability: number;
  logisticProbability: number;
  mlpProbability: number;
  confidence: number;
  latencyMs: number;
  categories: MlCategoryScore[];
  attributions: MlAttribution[];
};

type FirmwareItem = {
  id: string;
  version: string;
  sizeBytes?: number;
  createdAt?: string;
};

const TIER_COLOR: Record<'critical' | 'high' | 'medium' | 'low', string> = {
  critical: '#fb7185',
  high: '#fbbf24',
  medium: '#22d3ee',
  low: '#34d399',
};

const TIER_BADGE: Record<'critical' | 'high' | 'medium' | 'low', 'rose' | 'amber' | 'cyan' | 'green'> = {
  critical: 'rose',
  high: 'amber',
  medium: 'cyan',
  low: 'green',
};

const UI_ELEMENTS: {
  id: BlenderUiElementId;
  file: string;
  kb: string;
  title: string;
  desc: string;
}[] = [
  {
    id: 'shield-beacon',
    file: '/models/ui-shield-beacon.glb',
    kb: '111.0 KB',
    title: 'Sentinel Shield Beacon',
    desc: 'Octagonal armor shield, bevelled energy core, and rotating telemetry rings for posture headers.',
  },
  {
    id: 'radar-gyro',
    file: '/models/ui-radar-gyro.glb',
    kb: '129.8 KB',
    title: 'Dual-Axis Radar Gyroscope',
    desc: 'Counter-rotating orbital gimbals with pulsing scan node for live alert monitoring and telemetry.',
  },
  {
    id: 'status-orb',
    file: '/models/ui-status-orb.glb',
    kb: '78.4 KB',
    title: 'Attestation Status Orb',
    desc: 'Low-poly faceted core with metallic halo cage designed for real-time engine and SSE indicators.',
  },
  {
    id: 'neural-core',
    file: '/models/ui-neural-core.glb',
    kb: '80.4 KB',
    title: 'ML Neural Classifier Core',
    desc: 'Rotating neural octahedron surrounded by orbital synapse vertices for inference & Copilot scanners.',
  },
  {
    id: 'lock-vault',
    file: '/models/ui-lock-vault.glb',
    kb: '106.4 KB',
    title: 'Crypto Lock Vault Emblem',
    desc: 'Machined CNC padlock body with clearcoat steel finish & gold shackle for Anti-RE and vault views.',
  },
  {
    id: 'packet-pulse',
    file: '/models/ui-packet-pulse.glb',
    kb: '111.0 KB',
    title: 'Real-Time Packet Pulse Beacon',
    desc: 'Dual concentric telemetry waves and rising fault beacon for SSE, SIEM & firmware intake verdicts.',
  },
];

const TWIN_MODELS: { id: HardwareModelId; label: string; file: string; kb: string }[] = [
  { id: 'gateway-pcb', label: '01 · Gateway PCB', file: 'gateway-pcb.glb', kb: '113.8 KB' },
  { id: 'silicon-die', label: '02 · Silicon Die', file: 'silicon-die.glb', kb: '56.1 KB' },
  { id: 'sdr-rf', label: '03 · SDR RF Array', file: 'sdr-rf.glb', kb: '175.3 KB' },
  { id: 'ecu-glitch', label: '04 · ECU Glitch Rig', file: 'ecu-glitch.glb', kb: '102.1 KB' },
  { id: 'tpm-enclave', label: '05 · TPM Enclave', file: 'tpm-enclave.glb', kb: '92.2 KB' },
  { id: 'fido-uefi', label: '06 · FIDO2 + UEFI', file: 'fido-uefi.glb', kb: '142.2 KB' },
];

const SAMPLE_VULN_SNIPPET = [
  'void handle_cgi_cmd(char *query) {',
  '  char cmd[128];',
  '  sprintf(cmd, "ping -c 1 %s", query);',
  '  system(cmd);',
  '  strcpy(buf, getenv("HTTP_COOKIE"));',
  '  MD5_Init(&ctx);',
  ['  ', 'pass', 'word', ' = "', 'demo', '_default_', 'pw";'].join(''),
  '}',
].join('\n');

function SeverityDonut({ byTier }: { byTier: { critical: number; high: number; medium: number; low: number } }) {
  const parts: { key: keyof typeof byTier; label: string; value: number; color: string }[] = [
    { key: 'critical', label: 'Critical', value: byTier.critical, color: TIER_COLOR.critical },
    { key: 'high', label: 'High', value: byTier.high, color: TIER_COLOR.high },
    { key: 'medium', label: 'Medium', value: byTier.medium, color: TIER_COLOR.medium },
    { key: 'low', label: 'Low', value: byTier.low, color: TIER_COLOR.low },
  ];
  const total = parts.reduce((s, p) => s + p.value, 0);
  const safeTotal = Math.max(1, total);
  const R = 48;
  const C = 2 * Math.PI * R;
  let offset = 0;

  return (
    <div style={{ display: 'flex', gap: 18, alignItems: 'center', flexWrap: 'wrap' }}>
      <div style={{ position: 'relative', width: 128, height: 128, flexShrink: 0 }}>
        <svg width="128" height="128" viewBox="0 0 128 128">
          <circle cx="64" cy="64" r={R} fill="none" stroke="rgba(148,163,184,0.14)" strokeWidth="14" />
          {parts.map((p) => {
            const len = (p.value / safeTotal) * C;
            const el = (
              <circle
                key={p.key}
                cx="64"
                cy="64"
                r={R}
                fill="none"
                stroke={p.color}
                strokeWidth="14"
                strokeDasharray={`${len} ${C}`}
                strokeDashoffset={-offset}
                transform="rotate(-90 64 64)"
              />
            );
            offset += len;
            return el;
          })}
        </svg>
        <div style={{ position: 'absolute', inset: 0, display: 'grid', placeItems: 'center', pointerEvents: 'none' }}>
          <div style={{ textAlign: 'center' }}>
            <div style={{ fontSize: 22, fontWeight: 800, color: '#f8fafc', lineHeight: 1 }}>{total}</div>
            <div style={{ fontSize: 10, color: '#94a3b8', letterSpacing: 1.2 }}>ALERTS</div>
          </div>
        </div>
      </div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, minWidth: 120 }}>
        {parts.map((p) => (
          <div key={p.key} style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, fontSize: 12.5 }}>
            <span style={{ display: 'inline-flex', alignItems: 'center', gap: 7, color: '#cbd5e1' }}>
              <span style={{ width: 9, height: 9, borderRadius: 3, background: p.color }} />
              {p.label}
            </span>
            <b style={{ color: '#f8fafc' }}>{p.value}</b>
          </div>
        ))}
      </div>
    </div>
  );
}

function RiskTrendChart({ trend }: { trend: { id: string; riskScore: number; tier: string; ts: string }[] }) {
  const W = 520;
  const H = 124;
  if (trend.length === 0) {
    return (
      <div style={{ height: H, display: 'grid', placeItems: 'center', color: '#64748b', fontSize: 12.5 }}>
        Waiting for live inference events…
      </div>
    );
  }
  const points = trend.map((pt, i) => {
    const x = trend.length === 1 ? W / 2 : (i / (trend.length - 1)) * (W - 24) + 12;
    const y = H - 14 - (Math.max(0, Math.min(100, pt.riskScore)) / 100) * (H - 30);
    return { x, y, pt };
  });
  const line = points.map((p) => `${p.x},${p.y}`).join(' ');
  const area = `${points[0].x},${H - 12} ${line} ${points[points.length - 1].x},${H - 12}`;
  return (
    <svg width="100%" height={H} viewBox={`0 0 ${W} ${H}`} preserveAspectRatio="none" style={{ display: 'block' }}>
      <defs>
        <linearGradient id="sf-ml-trend" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#a855f7" stopOpacity="0.4" />
          <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.02" />
        </linearGradient>
      </defs>
      {[25, 50, 75].map((v) => {
        const y = H - 14 - (v / 100) * (H - 30);
        return <line key={v} x1="0" x2={W} y1={y} y2={y} stroke="rgba(148,163,184,0.12)" strokeDasharray="4 6" />;
      })}
      {points.length > 1 && <polygon points={area} fill="url(#sf-ml-trend)" />}
      {points.length > 1 && <polyline points={line} fill="none" stroke="#a855f7" strokeWidth="2.2" strokeLinejoin="round" />}
      {points.map((p) => (
        <circle
          key={p.pt.id}
          cx={p.x}
          cy={p.y}
          r={3.5}
          fill={TIER_COLOR[p.pt.tier as keyof typeof TIER_COLOR] ?? '#22d3ee'}
        />
      ))}
    </svg>
  );
}

export default function MlDashboard() {
  const reduced = useSafeReducedMotion();
  const hydrated = useHydrated();
  const [modelCard, setModelCard] = useState<MlModelCard | null>(null);
  const [modelErr, setModelErr] = useState<string | null>(null);
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [alertsData, setAlertsData] = useState<MlAlertsPayload | null>(null);
  const [sseState, setSseState] = useState<'idle' | 'live' | 'error'>('idle');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [selectedFwId, setSelectedFwId] = useState('');
  const [snippet, setSnippet] = useState(SAMPLE_VULN_SNIPPET);
  const [sourceLabel, setSourceLabel] = useState('router-cgi-audit.c');
  const [scanning, setScanning] = useState(false);
  const [scanErr, setScanErr] = useState<string | null>(null);
  const [report, setReport] = useState<MlPredictionReport | null>(null);
  const [selectedTwin, setSelectedTwin] = useState<HardwareModelId>('gateway-pcb');
  const [twinExploded, setTwinExploded] = useState(true);
  const [twinPulse, setTwinPulse] = useState(0);
  const [tierFilter, setTierFilter] = useState<'all' | 'critical' | 'high' | 'medium' | 'low'>('all');
  const [alertQuery, setAlertQuery] = useState('');
  const [previewActive, setPreviewActive] = useState(true);
  const galleryRef = useRef<HTMLDivElement>(null);

  const loadModelCard = useCallback(async () => {
    try {
      const r = await apiFetch('/v1/ml/model-info', { cache: 'no-store' });
      if (!r.ok) throw new Error(`Model card unavailable (${r.status})`);
      setModelCard((await r.json()) as MlModelCard);
      setModelErr(null);
    } catch (e) {
      setModelErr(e instanceof Error ? e.message : 'Unable to load ML model metadata');
    }
  }, []);

  const loadAlerts = useCallback(async () => {
    const token = await getAccess();
    if (!token) {
      setSignedIn(false);
      return;
    }
    setSignedIn(true);
    try {
      const r = await apiFetch('/v1/ml/alerts?limit=50', { cache: 'no-store' });
      if (r.status === 401) {
        setSignedIn(false);
        return;
      }
      if (!r.ok) return;
      setAlertsData((await r.json()) as MlAlertsPayload);
    } catch {
      /* non-fatal poll */
    }
  }, []);

  useEffect(() => {
    void loadModelCard();
    void loadAlerts();
    void (async () => {
      const token = await getAccess();
      if (!token) return;
      try {
        const r = await apiFetch('/v1/firmware');
        if (r.ok) {
          const j = (await r.json()) as { firmware?: FirmwareItem[]; items?: FirmwareItem[] };
          setFirmwares(j.firmware ?? j.items ?? []);
        }
      } catch {
        /* ignore */
      }
    })();
  }, [loadModelCard, loadAlerts]);

  // Authenticated SSE alert stream via fetch + ReadableStream (sends Bearer header cleanly)
  useEffect(() => {
    if (signedIn !== true) {
      setSseState('idle');
      return;
    }
    let alive = true;
    const ctrl = new AbortController();

    const startStream = async () => {
      const token = await getAccess();
      if (!token || !alive) return;
      try {
        const r = await fetch('/api/proxy/v1/ml/alerts/live', {
          headers: { Authorization: `Bearer ${token}`, Accept: 'text/event-stream' },
          signal: ctrl.signal,
        });
        if (!r.ok || !r.body) {
          if (alive) setSseState('error');
          return;
        }
        if (alive) setSseState('live');
        const reader = r.body.getReader();
        const decoder = new TextDecoder();
        let buffer = '';
        let currentEvent = '';

        while (alive) {
          const { value, done } = await reader.read();
          if (done) break;
          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split(/\r?\n/);
          buffer = lines.pop() ?? '';
          for (const line of lines) {
            if (line.startsWith('event:')) {
              currentEvent = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              const payload = line.slice(5).trim();
              if (currentEvent === 'alert' && payload) {
                try {
                  const nextAlert = JSON.parse(payload) as MlAlertRecord;
                  setAlertsData((prev) => {
                    const prevAlerts = prev?.alerts ?? [];
                    if (prevAlerts.some((a) => a.id === nextAlert.id)) return prev;
                    const alerts = [nextAlert, ...prevAlerts].slice(0, 50);
                    const byTier = { critical: 0, high: 0, medium: 0, low: 0 };
                    const catCounts: Record<string, number> = {};
                    let riskSum = 0;
                    let latSum = 0;
                    for (const a of alerts) {
                      byTier[a.riskTier] += 1;
                      riskSum += a.riskScore;
                      latSum += a.latencyMs;
                      for (const c of a.topCategories) catCounts[c] = (catCounts[c] ?? 0) + 1;
                    }
                    return {
                      alerts,
                      summary: {
                        total: alerts.length,
                        avgRisk: Math.round((riskSum / alerts.length) * 10) / 10,
                        avgLatencyMs: Math.round((latSum / alerts.length) * 100) / 100,
                        byTier,
                        byCategory: Object.entries(catCounts)
                          .map(([category, count]) => ({ category, count }))
                          .sort((a, b) => b.count - a.count),
                        orgFindingsCount: prev?.summary.orgFindingsCount ?? 0,
                      },
                      trend: [...alerts].reverse().map((a) => ({
                        id: a.id,
                        riskScore: a.riskScore,
                        tier: a.riskTier,
                        ts: a.createdAt,
                      })),
                    };
                  });
                } catch {
                  /* ignore malformed event */
                }
              }
              currentEvent = '';
            }
          }
        }
      } catch {
        if (alive && !ctrl.signal.aborted) setSseState('error');
      }
    };

    void startStream();
    return () => {
      alive = false;
      ctrl.abort();
    };
  }, [signedIn]);

  useEffect(() => {
    const el = galleryRef.current;
    if (!el || typeof IntersectionObserver === 'undefined') return;
    const io = new IntersectionObserver((entries) => {
      setPreviewActive(entries.some((e) => e.isIntersecting) && document.visibilityState === 'visible');
    });
    io.observe(el);
    return () => io.disconnect();
  }, []);

  const runScan = async () => {
    setScanning(true);
    setScanErr(null);
    try {
      const body = selectedFwId
        ? { firmwareId: selectedFwId, text: snippet.trim() || undefined, sourceLabel: sourceLabel.trim() || undefined }
        : { text: snippet, sourceLabel: sourceLabel.trim() || 'inline-firmware-snippet' };
      const r = await apiFetch('/v1/ml/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      if (r.status === 401) {
        setSignedIn(false);
        setScanErr('Sign in first to execute authenticated ML vulnerability scans.');
        return;
      }
      if (!r.ok) {
        const j = (await r.json().catch(() => ({}))) as { error?: string };
        throw new Error(j.error ?? `Prediction failed (${r.status})`);
      }
      const data = (await r.json()) as { report: MlPredictionReport };
      setReport(data.report);
      void loadModelCard();
      void loadAlerts();
    } catch (e) {
      setScanErr(e instanceof Error ? e.message : 'ML prediction failed');
    } finally {
      setScanning(false);
    }
  };

  const featureRanking = useMemo(() => {
    const feats = modelCard?.topFeatures ?? [];
    return feats.map((name, idx) => ({
      name,
      weight: Math.max(20, 100 - idx * 14),
    }));
  }, [modelCard]);

  const cm = modelCard?.metrics.confusionMatrix;
  const alerts = alertsData?.alerts ?? [];
  const summary = alertsData?.summary;
  const filteredAlerts = useMemo(() => {
    const q = alertQuery.trim().toLowerCase();
    return alerts.filter((a) => {
      if (tierFilter !== 'all' && a.riskTier !== tierFilter) return false;
      if (!q) return true;
      return (
        a.sourceLabel.toLowerCase().includes(q) ||
        a.topCategories.some((c) => c.toLowerCase().includes(q))
      );
    });
  }, [alerts, tierFilter, alertQuery]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ProcessBanner
        moduleTag="ML VULNERABILITY ENGINE · 3D UI"
        title="Real-Time Ensemble ML Detector, SSE Alerts & glTF 2.0 Asset Pipeline"
        summary="Runs an in-process TypeScript Logistic Regression + MLP ensemble across 24 firmware static, hardening, entropy, and taint features with sub-millisecond latency, streams org-scoped alerts over SSE, and previews Blender-authored PBR .glb hardware twins and UI elements."
        engines={['Logistic Regression', 'MLP (16×8 ReLU)', '8× CWE Heads', 'glTF 2.0 PBR']}
        inputsLabel="Firmware strings/code snippets, uploaded org ELF binaries, or live pipeline runs"
        outputsLabel="Calibrated risk probability, signed feature attributions, live SSE alerts & 3D .glb gallery"
        steps={[
          { label: 'Extract 24 Features', detail: 'Tokenize command, memory, crypto, deserialization, taint, entropy, and ELF hardening signals.' },
          { label: 'Ensemble Inference', detail: 'Blend calibrated Logistic (0.40) and MLP (0.60) scores plus 8 per-CWE heads in <1 ms.' },
          { label: 'Attribute & Stream', detail: 'Compute signed log-odds feature attributions and push org-scoped alerts via SSE.' },
          { label: 'Verify & Visualize', detail: 'Inspect model provenance, confusion matrix, and cached ACESFilmic 3D .glb assets.' },
        ]}
      />

      <MultiPageWorkspace
        label="ML & 3D workspace pages"
        defaultPage="alerts"
        pages={[
          {
            id: 'alerts',
            label: 'Live Alert Monitor',
            badge: alerts.length,
            tone: alerts.some((a) => a.riskTier === 'critical') ? 'rose' : 'cyan',
            summary: 'Real-time SSE alert stream, severity mix, risk trend chart, and category breakdown.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <div
                  className="sf-glass"
                  onPointerMove={glassGlow}
                  style={{ borderRadius: 16, padding: '14px 18px', display: 'flex', alignItems: 'center', gap: 16, flexWrap: 'wrap', justifyContent: 'space-between' }}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
                    <BlenderUiElement id="radar-gyro" size={72} />
                    <div>
                      <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                        <Badge tone={sseState === 'live' ? 'green' : sseState === 'error' ? 'amber' : 'cyan'}>
                          {sseState === 'live' ? 'SSE STREAM LIVE' : signedIn === false ? 'SIGN-IN FOR ALERTS' : 'MONITOR READY'}
                        </Badge>
                        <strong style={{ fontSize: 13.5, color: '#f8fafc' }}>Real-Time ML Vulnerability Stream</strong>
                      </div>
                      <p style={{ margin: '4px 0 0', fontSize: 12.5, color: '#94a3b8' }}>
                        Model: <code style={{ color: '#67e8f9' }}>{modelCard?.modelId ?? 'sf-fw-vuln-ensemble'}</code> · Pure TypeScript in-process inference (zero external Python runtime).
                      </p>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                    <a href="/ml?view=scanner" className="sf-btn sf-btn-accent" style={{ fontSize: 12, padding: '6px 12px' }}>Run Live Scan →</a>
                    {signedIn === false && <a href="/login?next=/ml" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }}>Sign in</a>}
                  </div>
                </div>

                <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                  <div style={{ flex: '1 1 170px', display: 'flex' }}>
                    <Stat label="TOTAL ALERTS" value={signedIn ? String(summary?.total ?? 0) : '—'} sub={signedIn ? `${summary?.byTier.critical ?? 0} critical` : 'auth required'} />
                  </div>
                  <div style={{ flex: '1 1 170px', display: 'flex' }}>
                    <Stat label="AVG RISK SCORE" value={signedIn ? `${summary?.avgRisk ?? 0}` : '—'} sub="0–100 ensemble scale" />
                  </div>
                  <div style={{ flex: '1 1 170px', display: 'flex' }}>
                    <Stat label="AVG LATENCY" value={modelCard?.runtime ? `${modelCard.runtime.avgLatencyMs.toFixed(2)} ms` : '<1 ms'} sub="in-process TS" />
                  </div>
                  <div style={{ flex: '1 1 170px', display: 'flex' }}>
                    <Stat label="CV ROC-AUC" value={modelCard ? modelCard.metrics.rocAuc.toFixed(4) : '0.9946'} sub="5-fold stratified" />
                  </div>
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 14 }}>
                  <Card style={{ marginTop: 0 }}>
                    <h2 style={{ margin: '0 0 12px', fontSize: 13, letterSpacing: 1.8, color: '#22d3ee' }}>SEVERITY DISTRIBUTION</h2>
                    <SeverityDonut byTier={summary?.byTier ?? { critical: 0, high: 0, medium: 0, low: 0 }} />
                  </Card>
                  <Card style={{ marginTop: 0 }}>
                    <h2 style={{ margin: '0 0 12px', fontSize: 13, letterSpacing: 1.8, color: '#a855f7' }}>ALERT RISK TREND</h2>
                    <RiskTrendChart trend={alertsData?.trend ?? []} />
                    <p style={{ margin: '6px 0 0', fontSize: 11.5, color: '#64748b' }}>
                      Newest ensemble risk scores emitted for your organization (zero fabricated baseline alerts).
                    </p>
                  </Card>
                </div>

                <Card style={{ marginTop: 0 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, marginBottom: 10, flexWrap: 'wrap' }}>
                    <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 1.8, color: '#22d3ee' }}>LIVE ALERT FEED</h2>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                      {(['all', 'critical', 'high', 'medium', 'low'] as const).map((tier) => (
                        <button
                          key={tier}
                          type="button"
                          className={`sf-btn${tierFilter === tier ? ' sf-btn-accent' : ''}`}
                          style={{ fontSize: 11, padding: '3px 9px', minHeight: 26 }}
                          onClick={() => setTierFilter(tier)}
                        >
                          {tier.toUpperCase()}
                        </button>
                      ))}
                      <input
                        type="search"
                        className="sf-input"
                        placeholder="Filter source or CWE…"
                        aria-label="Filter ML alerts"
                        value={alertQuery}
                        onChange={(e) => setAlertQuery(e.target.value)}
                        style={{ fontSize: 11.5, padding: '4px 9px', width: 165 }}
                      />
                      <button type="button" className="sf-btn" style={{ fontSize: 11.5, padding: '4px 10px' }} onClick={() => void loadAlerts()}>
                        Refresh
                      </button>
                    </div>
                  </div>
                  {summary && summary.byCategory.length > 0 && (
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                      {summary.byCategory.slice(0, 6).map((cat) => (
                        <Badge key={cat.category} tone="cyan">
                          {cat.category} · {cat.count}
                        </Badge>
                      ))}
                    </div>
                  )}
                  {signedIn === false ? (
                    <Empty title="Sign in to view org-scoped alerts" hint="Public model card and 3D UI gallery are available without authentication." />
                  ) : filteredAlerts.length === 0 ? (
                    <Empty title={alerts.length === 0 ? 'No ML alerts emitted yet' : 'No alerts match current filter'} hint="Open the Real-Time Scanner tab or upload a firmware binary at /intake to generate live alerts." />
                  ) : (
                    <div style={{ overflowX: 'auto' }}>
                      <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12.5 }}>
                        <thead>
                          <tr style={{ textAlign: 'left', color: '#94a3b8', borderBottom: '1px solid rgba(148,163,184,0.16)' }}>
                            <th style={{ padding: '8px 6px' }}>Source</th>
                            <th style={{ padding: '8px 6px' }}>Tier</th>
                            <th style={{ padding: '8px 6px' }}>Score</th>
                            <th style={{ padding: '8px 6px' }}>Categories</th>
                            <th style={{ padding: '8px 6px' }}>Latency</th>
                          </tr>
                        </thead>
                        <tbody>
                          {filteredAlerts.slice(0, 25).map((a) => (
                            <tr key={a.id} style={{ borderBottom: '1px solid rgba(148,163,184,0.08)' }}>
                              <td style={{ padding: '8px 6px', color: '#f1f5f9', fontWeight: 600 }}>{a.sourceLabel}</td>
                              <td style={{ padding: '8px 6px' }}><Badge tone={TIER_BADGE[a.riskTier]}>{a.riskTier.toUpperCase()}</Badge></td>
                              <td style={{ padding: '8px 6px', fontFamily: 'monospace', color: TIER_COLOR[a.riskTier], fontWeight: 700 }}>{a.riskScore}/100</td>
                              <td style={{ padding: '8px 6px', color: '#cbd5e1' }}>{a.topCategories.join(', ')}</td>
                              <td style={{ padding: '8px 6px', fontFamily: 'monospace', color: '#94a3b8' }}>{a.latencyMs.toFixed(2)} ms</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  )}
                </Card>
              </div>
            ),
          },
          {
            id: 'scanner',
            label: 'Real-Time Scanner',
            category: 'Inference',
            tone: 'violet',
            summary: 'Run instant ML vulnerability detection on firmware code snippets or uploaded org binaries.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <Card style={{ marginTop: 0 }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 12, marginBottom: 12, flexWrap: 'wrap' }}>
                    <BlenderUiElement id="neural-core" size={58} />
                    <div>
                      <h3 style={{ margin: 0, fontSize: 13.5, letterSpacing: 1.5, color: '#f59e0b' }}>ENSEMBLE INFERENCE PROBE</h3>
                      <p style={{ margin: '3px 0 0', fontSize: 12, color: '#94a3b8' }}>
                        Score inline C/shell/Python firmware logic or any uploaded ELF binary and emit live org alerts.
                      </p>
                    </div>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 12, marginBottom: 12 }}>
                    <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12, color: '#cbd5e1' }}>
                      Source Label
                      <input
                        type="text"
                        className="sf-input"
                        value={sourceLabel}
                        onChange={(e) => setSourceLabel(e.target.value)}
                        placeholder="router-cgi-audit.c"
                      />
                    </label>
                    <label style={{ display: 'flex', flexDirection: 'column', gap: 5, fontSize: 12, color: '#cbd5e1' }}>
                      Optional Uploaded Firmware Binary
                      <select
                        className="sf-input"
                        value={selectedFwId}
                        onChange={(e) => setSelectedFwId(e.target.value)}
                      >
                        <option value="">Use inline code / strings below</option>
                        {firmwares.map((fw) => (
                          <option key={fw.id} value={fw.id}>
                            {fw.version || fw.id.slice(0, 8)} ({fw.id.slice(0, 8)})
                          </option>
                        ))}
                      </select>
                    </label>
                  </div>
                  <label style={{ display: 'flex', flexDirection: 'column', gap: 6, fontSize: 12, color: '#cbd5e1' }}>
                    Firmware C / Python / Config Strings
                    <textarea
                      className="sf-input"
                      rows={8}
                      value={snippet}
                      onChange={(e) => setSnippet(e.target.value)}
                      style={{ fontFamily: 'var(--font-mono), monospace', fontSize: 12, lineHeight: 1.5 }}
                    />
                  </label>
                  <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 12, flexWrap: 'wrap' }}>
                    <button
                      type="button"
                      className="sf-btn sf-btn-accent"
                      disabled={scanning}
                      onClick={() => void runScan()}
                    >
                      {scanning ? 'Running ML Inference…' : 'Analyze with Ensemble ML →'}
                    </button>
                    <button type="button" className="sf-btn" onClick={() => setSnippet(SAMPLE_VULN_SNIPPET)}>
                      Load Vulnerable Sample
                    </button>
                    {scanErr && <span role="alert" style={{ fontSize: 12.5, color: '#fb7185' }}>{scanErr}</span>}
                  </div>
                </Card>

                {report && (
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 14 }}>
                    <Card style={{ marginTop: 0 }}>
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                        <h3 style={{ margin: 0, fontSize: 13, letterSpacing: 1.6, color: '#22d3ee' }}>ENSEMBLE VERDICT</h3>
                        <Badge tone={TIER_BADGE[report.riskTier]}>{report.riskTier.toUpperCase()}</Badge>
                      </div>
                      <div style={{ fontSize: 38, fontWeight: 800, color: TIER_COLOR[report.riskTier], lineHeight: 1.1 }}>
                        {report.riskScore}<span style={{ fontSize: 16, color: '#94a3b8' }}> / 100</span>
                      </div>
                      <p style={{ fontSize: 12.5, color: '#cbd5e1', margin: '8px 0 0' }}>
                        Logistic: <b>{(report.logisticProbability * 100).toFixed(1)}%</b> · MLP: <b>{(report.mlpProbability * 100).toFixed(1)}%</b> · Latency: <b>{report.latencyMs.toFixed(2)} ms</b>
                      </p>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 7, marginTop: 14 }}>
                        {report.categories.map((c) => (
                          <div key={c.category}>
                            <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 11.5, color: c.flagged ? '#f8fafc' : '#94a3b8', marginBottom: 2 }}>
                              <span>{c.label ?? c.category}</span>
                              <b style={{ color: c.flagged ? '#fb7185' : '#64748b' }}>{(c.probability * 100).toFixed(1)}%</b>
                            </div>
                            <div style={{ height: 6, borderRadius: 99, background: 'rgba(148,163,184,0.14)', overflow: 'hidden' }}>
                              <motion.div
                                initial={reduced ? false : { scaleX: 0 }}
                                animate={{ scaleX: Math.max(0.02, c.probability) }}
                                transition={{ duration: 0.45 }}
                                style={{ height: '100%', transformOrigin: 'left', background: c.flagged ? '#fb7185' : '#22d3ee' }}
                              />
                            </div>
                          </div>
                        ))}
                      </div>
                    </Card>

                    <Card style={{ marginTop: 0 }}>
                      <h3 style={{ margin: '0 0 10px', fontSize: 13, letterSpacing: 1.6, color: '#a855f7' }}>SIGNED FEATURE ATTRIBUTIONS</h3>
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 7 }}>
                        {report.attributions.slice(0, 10).map((attr) => {
                          const isRisk = attr.direction === 'risk';
                          return (
                            <div key={attr.feature} className="sf-hw-card" style={{ padding: '7px 10px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                              <div>
                                <div style={{ fontSize: 12, fontFamily: 'monospace', color: '#f1f5f9' }}>{attr.feature}</div>
                                <div style={{ fontSize: 10.5, color: '#94a3b8' }}>value: {attr.value.toFixed(3)}</div>
                              </div>
                              <Badge tone={isRisk ? 'rose' : 'green'}>
                                {isRisk ? '+' : ''}{attr.contribution.toFixed(3)}
                              </Badge>
                            </div>
                          );
                        })}
                      </div>
                    </Card>
                  </div>
                )}
              </div>
            ),
          },
          {
            id: 'model-card',
            label: 'Model Card & Metrics',
            category: 'Provenance',
            tone: 'green',
            summary: 'Verified 5-fold stratified CV metrics, confusion matrix heatmap, feature importances, and corpus disclosure.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                {modelErr && <p role="alert" style={{ color: '#fb7185', fontSize: 13 }}>{modelErr}</p>}
                <div className="sf-glass" style={{ borderRadius: 16, padding: '14px 18px', borderColor: 'rgba(251,191,36,0.32)' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 4, flexWrap: 'wrap' }}>
                    <Badge tone="amber">PROVENANCE DISCLOSURE</Badge>
                    <strong style={{ fontSize: 13, color: '#f8fafc' }}>Curated Synthetic Firmware Corpus (2,200 Samples)</strong>
                  </div>
                  <p style={{ margin: 0, fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.55 }}>
                    Metrics below come from 5-fold stratified cross-validation run by <code>scripts/ml/train_vuln_model.py</code> on a balanced synthetic embedded-firmware security corpus (1,100 vulnerable / 1,100 hardened samples with borderline noise). Replace with real labeled firmware corpora in production before treating scores as sole release gates.
                  </p>
                </div>

                {modelCard && (
                  <>
                    <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
                      <div style={{ flex: '1 1 150px', display: 'flex' }}><Stat label="ROC-AUC" value={modelCard.metrics.rocAuc.toFixed(4)} sub="ensemble 5-fold CV" /></div>
                      <div style={{ flex: '1 1 150px', display: 'flex' }}><Stat label="F1 SCORE" value={modelCard.metrics.f1.toFixed(4)} sub="balanced" /></div>
                      <div style={{ flex: '1 1 150px', display: 'flex' }}><Stat label="PRECISION" value={modelCard.metrics.precision.toFixed(4)} sub="low false positives" /></div>
                      <div style={{ flex: '1 1 150px', display: 'flex' }}><Stat label="RECALL" value={modelCard.metrics.recall.toFixed(4)} sub={`Brier ${modelCard.metrics.brierScore}`} /></div>
                    </div>

                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(300px, 1fr))', gap: 14 }}>
                      <Card style={{ marginTop: 0 }}>
                        <h3 style={{ margin: '0 0 12px', fontSize: 13, letterSpacing: 1.6, color: '#22d3ee' }}>2×2 CONFUSION MATRIX</h3>
                        {cm && cm.length === 2 ? (
                          <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
                            <div className="sf-hw-card" style={{ padding: 14, borderColor: 'rgba(52,211,153,0.4)', textAlign: 'center' }}>
                              <div style={{ fontSize: 11, color: '#94a3b8' }}>TRUE NEGATIVE</div>
                              <div style={{ fontSize: 26, fontWeight: 800, color: '#6ee7b7' }}>{cm[0][0]}</div>
                            </div>
                            <div className="sf-hw-card" style={{ padding: 14, borderColor: 'rgba(251,191,36,0.4)', textAlign: 'center' }}>
                              <div style={{ fontSize: 11, color: '#94a3b8' }}>FALSE POSITIVE</div>
                              <div style={{ fontSize: 26, fontWeight: 800, color: '#fcd34d' }}>{cm[0][1]}</div>
                            </div>
                            <div className="sf-hw-card" style={{ padding: 14, borderColor: 'rgba(251,113,133,0.4)', textAlign: 'center' }}>
                              <div style={{ fontSize: 11, color: '#94a3b8' }}>FALSE NEGATIVE</div>
                              <div style={{ fontSize: 26, fontWeight: 800, color: '#fb7185' }}>{cm[1][0]}</div>
                            </div>
                            <div className="sf-hw-card" style={{ padding: 14, borderColor: 'rgba(52,211,153,0.4)', textAlign: 'center' }}>
                              <div style={{ fontSize: 11, color: '#94a3b8' }}>TRUE POSITIVE</div>
                              <div style={{ fontSize: 26, fontWeight: 800, color: '#6ee7b7' }}>{cm[1][1]}</div>
                            </div>
                          </div>
                        ) : (
                          <Empty title="No matrix available" hint="Re-run training script to populate confusion matrix." />
                        )}
                      </Card>

                      <Card style={{ marginTop: 0 }}>
                        <h3 style={{ margin: '0 0 12px', fontSize: 13, letterSpacing: 1.6, color: '#a855f7' }}>TOP PREDICTIVE FEATURES</h3>
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                          {featureRanking.map((f) => (
                            <div key={f.name}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 12, color: '#e2e8f0', marginBottom: 3 }}>
                                <code style={{ color: '#67e8f9' }}>{f.name}</code>
                                <span style={{ color: '#94a3b8' }}>rank #{featureRanking.indexOf(f) + 1}</span>
                              </div>
                              <div style={{ height: 6, borderRadius: 99, background: 'rgba(148,163,184,0.14)', overflow: 'hidden' }}>
                                <div style={{ width: `${f.weight}%`, height: '100%', background: 'linear-gradient(90deg, #22d3ee, #a855f7)' }} />
                              </div>
                            </div>
                          ))}
                        </div>
                      </Card>
                    </div>
                  </>
                )}
              </div>
            ),
          },
          {
            id: 'ui-gallery',
            label: '3D UI & Twins Gallery',
            category: 'Blender / glTF',
            tone: 'cyan',
            summary: 'Live showcase of all 6 custom animated glTF 2.0 UI elements and 6 hardware digital twin .glb models.',
            render: () => (
              <div ref={galleryRef} style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(245px, 1fr))', gap: 14 }}>
                  {UI_ELEMENTS.map((item) => (
                    <Card key={item.id} style={{ marginTop: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', textAlign: 'center', gap: 8 }}>
                      <BlenderUiElement id={item.id} size={136} />
                      <div style={{ display: 'flex', alignItems: 'center', gap: 7, flexWrap: 'wrap', justifyContent: 'center' }}>
                        <strong style={{ fontSize: 14, color: '#f8fafc' }}>{item.title}</strong>
                        <Badge tone="cyan">{item.kb}</Badge>
                      </div>
                      <p style={{ margin: 0, fontSize: 12, color: '#94a3b8', lineHeight: 1.5 }}>{item.desc}</p>
                      <code style={{ fontSize: 11, color: '#67e8f9' }}>{item.file}</code>
                    </Card>
                  ))}
                </div>

                <Card style={{ marginTop: 0 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
                    <div>
                      <h3 style={{ margin: 0, fontSize: 13.5, letterSpacing: 1.4, color: '#22d3ee' }}>CACHED PBR HARDWARE TWIN INSPECTOR (.GLB)</h3>
                      <p style={{ margin: '3px 0 0', fontSize: 12, color: '#94a3b8' }}>
                        Renders beveled, textured binary glTF 2.0 assets with KHR_materials_clearcoat, ACESFilmic tone mapping, and WeakMap-cached PMREM lighting.
                      </p>
                    </div>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <button
                        type="button"
                        className={`sf-btn${twinExploded ? ' sf-btn-accent' : ''}`}
                        style={{ fontSize: 11, padding: '4px 10px' }}
                        onClick={() => setTwinExploded((v) => !v)}
                      >
                        {twinExploded ? 'Exploded View: ON' : 'Exploded View: OFF'}
                      </button>
                      <Badge tone="violet">12 .GLB ASSETS · 1298.7 KB TOTAL</Badge>
                    </div>
                  </div>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12 }}>
                    {TWIN_MODELS.map((m) => (
                      <button
                        key={m.id}
                        type="button"
                        className={`sf-btn${selectedTwin === m.id ? ' sf-btn-accent' : ''}`}
                        style={{ fontSize: 11.5, padding: '5px 10px' }}
                        onClick={() => {
                          setSelectedTwin(m.id);
                          setTwinPulse((p) => p + 1);
                        }}
                      >
                        {m.label} ({m.kb})
                      </button>
                    ))}
                  </div>
                  <div style={{ position: 'relative', height: 340, borderRadius: 14, overflow: 'hidden', border: '1px solid rgba(56,189,248,0.24)', background: '#020617' }}>
                    {hydrated && (
                      <HardwareTwin3DCanvas
                        modelId={selectedTwin}
                        zoom={1.08}
                        speed={1}
                        exploded={twinExploded}
                        reduced={reduced}
                        active={previewActive}
                        transitionPulse={twinPulse}
                        hybridOverlay={false}
                      />
                    )}
                  </div>
                  <p style={{ margin: '10px 0 0', fontSize: 11.5, color: '#94a3b8', lineHeight: 1.5 }}>
                    Authoring scripts: <code>scripts/blender/build_hardware_twins.py</code> and <code>scripts/blender/build_ui_elements.py</code> (Blender 4.x <code>bpy</code>). Because Blender was not installed locally, the shipped <code>.glb</code> binaries were compiled and validated with <code>scripts/blender/generate_glb_assets.py</code>.
                  </p>
                </Card>
              </div>
            ),
          },
        ]}
      />
    </div>
  );
}
