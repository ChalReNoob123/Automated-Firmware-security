'use client';
import { useCallback, useEffect, useId, useRef, useState } from 'react';
import { Badge, Card, Code, Empty, glassGlow } from './ui';
import { SessionChip } from './Gate';
import { apiFetch, getAccess } from '../lib/auth';
import { fmtUtcDateTime } from '../lib/time';

export type LbStrategy =
  | 'least-connections'
  | 'round-robin'
  | 'weighted-response-time'
  | 'power-of-two-choices'
  | 'weighted-round-robin'
  | 'ip-hash';

export type LbPoolId = 'primary' | 'edge' | 'worker';

export const LB_STRATEGY_OPTIONS: { value: LbStrategy; label: string }[] = [
  { value: 'least-connections', label: 'Least Connections' },
  { value: 'round-robin', label: 'Round Robin' },
  { value: 'weighted-response-time', label: 'Weighted Response Time' },
  { value: 'power-of-two-choices', label: 'Power of Two Choices' },
  { value: 'weighted-round-robin', label: 'Weighted Round Robin' },
  { value: 'ip-hash', label: 'IP Hash (Sticky)' },
];

export type LbNodeState = {
  id: string;
  label: string;
  weight: number;
  status: 'healthy' | 'degraded' | 'open-circuit';
  activeConnections: number;
  totalRequests: number;
  totalErrors: number;
  consecutiveFailures: number;
  ewmaLatencyMs: number;
  circuitOpenedAt: number | null;
  lastHandledAt: string | null;
};

export type LbPoolStatus = {
  id: LbPoolId | string;
  label?: string;
  tier?: 'edge' | 'application' | 'worker';
  strategy: LbStrategy;
  failureThreshold?: number;
  circuitCooldownMs?: number;
  totalRequests?: number;
  totalErrors?: number;
  activeConnections?: number;
  activeNodes?: number;
  totalNodes?: number;
  nodes: LbNodeState[];
  latencyMs?: { p50?: number; p95?: number; p99?: number; avg?: number };
  latencyPercentiles?: { p50?: number; p95?: number; p99?: number };
  p50LatencyMs?: number;
  p95LatencyMs?: number;
  p99LatencyMs?: number;
};

export type LbStatusResponse = LbPoolStatus & {
  totalDispatched?: number;
  pool?: string;
  balancers?: LbPoolStatus[];
  layers?: Record<string, LbPoolStatus>;
};

type LbConfigPayload = {
  strategy?: LbStrategy;
  poolId?: LbPoolId;
  nodeHealth?: { nodeId: string; healthy: boolean; poolId?: LbPoolId };
  nodeWeight?: { nodeId: string; weight: number; poolId?: LbPoolId };
  reset?: boolean;
};

export type SelfScanFinding = {
  id: string;
  checkId: string;
  category: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  evidence: string;
  remediation: string;
  status: 'open' | 'resolved';
  detectedAt: string;
};

export type SelfScanReport = {
  scanId: string;
  trigger: 'scheduled' | 'manual' | 'copilot' | 'startup';
  startedAt: string;
  finishedAt: string;
  durationMs: number;
  score: number;
  status: 'secure' | 'warnings' | 'vulnerable';
  checksRun: number;
  checksPassed: number;
  findings: SelfScanFinding[];
  processSummary: string;
};

export type SelfScanStatusResponse = {
  enabled: boolean;
  intervalMs: number;
  lastScan: SelfScanReport | null;
  history: SelfScanReport[];
  openFindingsCount: number;
};

const NODE_TONE: Record<LbNodeState['status'], 'green' | 'amber' | 'rose'> = {
  healthy: 'green',
  degraded: 'amber',
  'open-circuit': 'rose',
};

const POSTURE_TONE: Record<SelfScanReport['status'], 'green' | 'amber' | 'rose'> = {
  secure: 'green',
  warnings: 'amber',
  vulnerable: 'rose',
};

const SEV_TONE: Record<SelfScanFinding['severity'], 'rose' | 'amber' | 'cyan' | 'gray'> = {
  critical: 'rose',
  high: 'amber',
  medium: 'cyan',
  low: 'gray',
  info: 'gray',
};

function readLatencyMetric(lb: LbPoolStatus, key: 'p50' | 'p95' | 'p99'): number {
  const fromObj = lb.latencyPercentiles?.[key] ?? lb.latencyMs?.[key];
  if (typeof fromObj === 'number') return Math.round(fromObj * 10) / 10;
  const direct = key === 'p50' ? lb.p50LatencyMs : key === 'p95' ? lb.p95LatencyMs : lb.p99LatencyMs;
  if (typeof direct === 'number') return Math.round(direct * 10) / 10;
  const sorted = lb.nodes.map((n) => n.ewmaLatencyMs).sort((a, b) => a - b);
  if (sorted.length === 0) return 0;
  const idx = key === 'p50' ? Math.floor(sorted.length * 0.5) : key === 'p95' ? Math.floor(sorted.length * 0.95) : sorted.length - 1;
  return Math.round((sorted[Math.min(sorted.length - 1, idx)] ?? 0) * 10) / 10;
}

export default function SelfScanAndBalancerPanel() {
  const strategyId = useId();
  const aliveRef = useRef(true);
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [lb, setLb] = useState<LbStatusResponse | null>(null);
  const [poolId, setPoolId] = useState<LbPoolId>('primary');
  const [scanStatus, setScanStatus] = useState<SelfScanStatusResponse | null>(null);

  const loadAll = useCallback(async () => {
    setError('');
    const tok = await getAccess();
    if (!aliveRef.current) return;
    if (!tok) {
      setSignedIn(false);
      setLoading(false);
      return;
    }
    setSignedIn(true);
    try {
      const [lbRes, ssRes] = await Promise.all([
        apiFetch('/v1/ops/load-balancer/status'),
        apiFetch('/v1/ops/self-scan/status'),
      ]);
      if (!aliveRef.current) return;
      if (lbRes.status === 401 || ssRes.status === 401) {
        setSignedIn(false);
        return;
      }
      if (!lbRes.ok) throw new Error(`Load balancer status HTTP ${lbRes.status}`);
      if (!ssRes.ok) throw new Error(`Self-scanner status HTTP ${ssRes.status}`);
      const [lbJson, ssJson] = await Promise.all([
        lbRes.json() as Promise<LbStatusResponse>,
        ssRes.json() as Promise<SelfScanStatusResponse>,
      ]);
      if (!aliveRef.current) return;
      setLb(lbJson);
      setScanStatus(ssJson);
    } catch (e) {
      if (aliveRef.current) setError((e as Error).message);
    } finally {
      if (aliveRef.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    aliveRef.current = true;
    void loadAll();
    const iv = setInterval(() => {
      if (document.visibilityState === 'visible') void loadAll();
    }, 20_000);
    return () => {
      aliveRef.current = false;
      clearInterval(iv);
    };
  }, [loadAll]);

  const updateLbConfig = async (payload: LbConfigPayload) => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const r = await apiFetch('/v1/ops/load-balancer/config', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
      const j = (await r.json().catch(() => ({}))) as LbStatusResponse & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (!aliveRef.current) return;
      setLb(j);
      if (payload.reset) {
        setNotice('Load balancer counters and circuits reset across all pools.');
      } else if (payload.strategy) {
        setNotice(`Load balancer ${payload.poolId ?? 'primary'} pool strategy set to ${payload.strategy}.`);
      } else if (payload.nodeWeight) {
        setNotice(`Node ${payload.nodeWeight.nodeId} weight set to ${payload.nodeWeight.weight}.`);
      } else if (payload.nodeHealth) {
        setNotice(`Node ${payload.nodeHealth.nodeId} marked ${payload.nodeHealth.healthy ? 'healthy' : 'open-circuit'}.`);
      }
    } catch (e) {
      if (aliveRef.current) setError((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const runSelfScanNow = async () => {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const r = await apiFetch('/v1/ops/self-scan/run', { method: 'POST' });
      const j = (await r.json().catch(() => ({}))) as SelfScanReport & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (!aliveRef.current) return;
      await loadAll();
      setNotice(`Self-scan ${j.scanId} finished: score ${j.score}/100 (${j.status.toUpperCase()}).`);
    } catch (e) {
      if (aliveRef.current) setError((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const toggleSelfScanner = async () => {
    if (!scanStatus) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const r = await apiFetch('/v1/ops/self-scan/toggle', {
        method: 'POST',
        body: JSON.stringify({ enabled: !scanStatus.enabled }),
      });
      const j = (await r.json().catch(() => ({}))) as SelfScanStatusResponse & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (!aliveRef.current) return;
      setScanStatus(j);
      setNotice(j.enabled ? '24/7 Security Self-Scanner resumed.' : '24/7 Security Self-Scanner paused.');
    } catch (e) {
      if (aliveRef.current) setError((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const restoreOpenCircuits = async (pool: LbPoolStatus) => {
    const tripped = pool.nodes.filter((n) => n.status === 'open-circuit');
    if (tripped.length === 0) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      let latest: LbStatusResponse | null = null;
      for (const n of tripped) {
        const r = await apiFetch('/v1/ops/load-balancer/config', {
          method: 'POST',
          body: JSON.stringify({ poolId: pool.id, nodeHealth: { nodeId: n.id, healthy: true, poolId: pool.id } }),
        });
        if (!r.ok) throw new Error(`Failed restoring ${n.id} (HTTP ${r.status})`);
        latest = (await r.json()) as LbStatusResponse;
      }
      if (!aliveRef.current) return;
      if (latest) setLb(latest);
      setNotice(`Restored ${tripped.length} open-circuit node(s) in ${pool.label ?? pool.id}.`);
    } catch (e) {
      if (aliveRef.current) setError((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const exportOpsReport = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      loadBalancer: lb,
      selfScanner: scanStatus,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinelforge-ops-snapshot.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    setNotice('Exported Load Balancer & Self-Scanner snapshot JSON.');
  };

  if (signedIn === false) {
    return (
      <Card style={{ marginTop: 0 }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', flexWrap: 'wrap', gap: 10 }}>
          <div>
            <h2 style={{ margin: 0, fontSize: 15, color: '#f8fafc' }}>Application Load Balancer &amp; 24/7 Security Self-Scanner</h2>
            <p style={{ margin: '4px 0 0', fontSize: 12.5, color: '#94a3b8' }}>
              Sign in to inspect live request balancing across nodes, circuit breakers, and continuous self-audit findings.
            </p>
          </div>
          <SessionChip signedIn={false} cta="Sign in to monitor ops" />
        </div>
      </Card>
    );
  }

  if (loading && !lb && !scanStatus) {
    return (
      <div role="status" aria-busy="true" aria-label="Loading Load Balancer and Self-Scanner status" style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(320px, 1fr))', gap: 16 }}>
        <Card style={{ marginTop: 0 }}>
          <div style={{ fontSize: 13, color: '#94a3b8' }}>Loading Application Load Balancer telemetry…</div>
        </Card>
        <Card style={{ marginTop: 0 }}>
          <div style={{ fontSize: 13, color: '#94a3b8' }}>Loading 24/7 Security Self-Scanner posture…</div>
        </Card>
      </div>
    );
  }

  const lastScan = scanStatus?.lastScan ?? null;
  const balancers: LbPoolStatus[] = lb?.balancers ?? (lb ? [lb] : []);
  const activePool: LbPoolStatus | null = balancers.find((p) => p.id === poolId) ?? lb;
  const totalReqs = activePool
    ? activePool.totalRequests ?? activePool.nodes.reduce((acc, n) => acc + n.totalRequests, 0)
    : 0;

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
      {error && (
        <div role="alert" className="sf-glass" style={{ borderRadius: 12, padding: '10px 14px', borderColor: 'rgba(244,63,94,0.45)', display: 'flex', gap: 10, alignItems: 'center' }}>
          <Badge tone="rose">OPS ERROR</Badge>
          <span style={{ color: '#fecdd3', fontSize: 12.5, flex: 1 }}>{error}</span>
          <button type="button" className="sf-btn" style={{ padding: '4px 10px', fontSize: 11.5 }} onClick={() => void loadAll()}>
            Retry
          </button>
        </div>
      )}
      {notice && (
        <div role="status" aria-live="polite" className="sf-glass" style={{ borderRadius: 12, padding: '9px 14px', borderColor: 'rgba(52,211,153,0.4)', display: 'flex', gap: 8, alignItems: 'center' }}>
          <Badge tone="green">UPDATED</Badge>
          <span style={{ color: '#a7f3d0', fontSize: 12.5 }}>{notice}</span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(330px, 1fr))', gap: 16, alignItems: 'start' }}>
        {/* Application Load Balancer Card */}
        <Card style={{ marginTop: 0 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
            <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 1.8, color: '#22d3ee' }}>
              APPLICATION LOAD BALANCER <span style={{ color: '#64748b', fontWeight: 500 }}>· {balancers.length} LAYERS</span>
            </h2>
            <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
              <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} disabled={busy} onClick={() => void loadAll()}>
                Refresh
              </button>
              {activePool && activePool.nodes.some((n) => n.status === 'open-circuit') && (
                <button type="button" className="sf-btn sf-btn-accent" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} disabled={busy} onClick={() => void restoreOpenCircuits(activePool)}>
                  Heal Circuits
                </button>
              )}
              <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} disabled={busy} onClick={() => void updateLbConfig({ reset: true })}>
                Reset Pool
              </button>
              <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} disabled={!lb && !scanStatus} onClick={exportOpsReport}>
                Export (.json)
              </button>
            </div>
          </div>

          {!lb || !activePool || activePool.nodes.length === 0 ? (
            <Empty title="No load balancer nodes active" hint="Backend /v1/* traffic populates node metrics automatically." />
          ) : (
            <>
              {balancers.length > 1 && (
                <div role="tablist" aria-label="Load balancer pools" style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 10 }}>
                  {balancers.map((pool) => {
                    const selected = pool.id === activePool.id;
                    return (
                      <button
                        key={pool.id}
                        type="button"
                        role="tab"
                        aria-selected={selected}
                        className={selected ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                        style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }}
                        disabled={busy}
                        onClick={() => setPoolId(pool.id as LbPoolId)}
                      >
                        {pool.label ?? pool.id} ({pool.nodes.filter((n) => n.status !== 'open-circuit').length}/{pool.nodes.length})
                      </button>
                    );
                  })}
                </div>
              )}
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 10 }}>
                <label htmlFor={strategyId} style={{ fontSize: 11.5, color: '#94a3b8' }}>
                  Routing Strategy:
                </label>
                <select
                  id={strategyId}
                  className="sf-input"
                  value={activePool.strategy}
                  disabled={busy}
                  onChange={(e) =>
                    void updateLbConfig({
                      strategy: e.target.value as LbStrategy,
                      poolId: activePool.id as LbPoolId,
                    })
                  }
                  style={{ maxWidth: 220, fontSize: 12 }}
                >
                  {LB_STRATEGY_OPTIONS.map((opt) => (
                    <option key={opt.value} value={opt.value}>
                      {opt.label}
                    </option>
                  ))}
                </select>
                <Badge tone="cyan">{totalReqs} reqs</Badge>
                {typeof activePool.activeConnections === 'number' && (
                  <Badge tone="violet">{activePool.activeConnections} active</Badge>
                )}
              </div>

              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: 8, marginBottom: 10, fontFamily: 'monospace', fontSize: 11.5 }}>
                <div className="sf-hw-card" style={{ padding: '7px 10px' }}>
                  <span style={{ color: '#94a3b8' }}>p50:</span> <strong>{readLatencyMetric(activePool, 'p50')}ms</strong>
                </div>
                <div className="sf-hw-card" style={{ padding: '7px 10px' }}>
                  <span style={{ color: '#94a3b8' }}>p95:</span> <strong>{readLatencyMetric(activePool, 'p95')}ms</strong>
                </div>
                <div className="sf-hw-card" style={{ padding: '7px 10px' }}>
                  <span style={{ color: '#94a3b8' }}>p99:</span> <strong>{readLatencyMetric(activePool, 'p99')}ms</strong>
                </div>
              </div>

              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {activePool.nodes.map((node) => (
                  <div key={node.id} className="sf-glass" style={{ borderRadius: 10, padding: '9px 11px', fontSize: 12 }}>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      <strong style={{ color: '#f8fafc' }}>{node.label}</strong>
                      <Code>{node.id}</Code>
                      <Badge tone={NODE_TONE[node.status]}>{node.status.toUpperCase()}</Badge>
                      <span style={{ marginLeft: 'auto', fontFamily: 'monospace', color: '#67e8f9', fontSize: 11.5 }}>
                        EWMA {Math.round(node.ewmaLatencyMs * 10) / 10}ms
                      </span>
                    </div>
                    <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginTop: 5, color: '#94a3b8', fontSize: 11.5, fontFamily: 'monospace' }}>
                      <span>Active: {node.activeConnections}</span>
                      <span>Requests: {node.totalRequests}</span>
                      <span>Errors: {node.totalErrors}</span>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        Weight: {node.weight}
                        <button
                          type="button"
                          className="sf-btn"
                          aria-label={`Decrease ${node.id} weight`}
                          style={{ padding: '1px 6px', fontSize: 10.5, minHeight: 20 }}
                          disabled={busy || node.weight <= 1}
                          onClick={() =>
                            void updateLbConfig({
                              poolId: activePool.id as LbPoolId,
                              nodeWeight: { nodeId: node.id, weight: Math.max(1, node.weight - 1) },
                            })
                          }
                        >
                          −
                        </button>
                        <button
                          type="button"
                          className="sf-btn"
                          aria-label={`Increase ${node.id} weight`}
                          style={{ padding: '1px 6px', fontSize: 10.5, minHeight: 20 }}
                          disabled={busy || node.weight >= 100}
                          onClick={() =>
                            void updateLbConfig({
                              poolId: activePool.id as LbPoolId,
                              nodeWeight: { nodeId: node.id, weight: Math.min(100, node.weight + 1) },
                            })
                          }
                        >
                          +
                        </button>
                      </span>
                      <button
                        type="button"
                        className="sf-btn"
                        style={{ marginLeft: 'auto', padding: '2px 8px', fontSize: 10.5, minHeight: 22 }}
                        disabled={busy}
                        onClick={() =>
                          void updateLbConfig({
                            poolId: activePool.id as LbPoolId,
                            nodeHealth: { nodeId: node.id, healthy: node.status === 'open-circuit' },
                          })
                        }
                      >
                        {node.status === 'open-circuit' ? 'Restore Node' : 'Trip Circuit'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </>
          )}
        </Card>

        {/* 24/7 Security Self-Scanner Card */}
        <Card style={{ marginTop: 0 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
            <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 1.8, color: '#a855f7' }}>24/7 SECURITY SELF-SCANNER</h2>
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
              {lastScan && <Badge tone={POSTURE_TONE[lastScan.status]}>{lastScan.status.toUpperCase()}</Badge>}
              <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} disabled={busy || !scanStatus} onClick={() => void toggleSelfScanner()}>
                {scanStatus?.enabled ? 'Pause 24/7 Scanner' : 'Resume 24/7 Scanner'}
              </button>
              <button type="button" className="sf-btn sf-btn-accent" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} disabled={busy} onClick={() => void runSelfScanNow()}>
                {busy ? 'Scanning…' : 'Run Self-Scan Now'}
              </button>
            </div>
          </div>

          {!lastScan ? (
            <Empty title="No self-scan report yet" hint="Click 'Run Self-Scan Now' to audit headers, CORS, RBAC, secrets, and SIEM integrity." />
          ) : (
            <>
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(120px, 1fr))', gap: 8, marginBottom: 10 }}>
                <div className="sf-hw-card" style={{ padding: '8px 10px' }}>
                  <span style={{ fontSize: 10.5, color: '#94a3b8' }}>SECURITY SCORE</span>
                  <strong style={{ fontSize: 19, color: lastScan.score >= 85 ? '#6ee7b7' : lastScan.score >= 60 ? '#fcd34d' : '#fda4af' }}>
                    {lastScan.score}/100
                  </strong>
                </div>
                <div className="sf-hw-card" style={{ padding: '8px 10px' }}>
                  <span style={{ fontSize: 10.5, color: '#94a3b8' }}>CHECKS PASSED</span>
                  <strong style={{ fontSize: 19, color: '#67e8f9' }}>
                    {lastScan.checksPassed}/{lastScan.checksRun}
                  </strong>
                </div>
                <div className="sf-hw-card" style={{ padding: '8px 10px' }}>
                  <span style={{ fontSize: 10.5, color: '#94a3b8' }}>OPEN FINDINGS</span>
                  <strong style={{ fontSize: 19, color: scanStatus && scanStatus.openFindingsCount > 0 ? '#fda4af' : '#6ee7b7' }}>
                    {scanStatus?.openFindingsCount ?? lastScan.findings.filter((f) => f.status === 'open').length}
                  </strong>
                </div>
              </div>

              <div className="sf-hw-card" style={{ padding: '8px 11px', marginBottom: 10, fontSize: 12, color: '#cbd5e1', lineHeight: 1.5 }}>
                <strong style={{ color: '#67e8f9' }}>Self-Audit Process:</strong> {lastScan.processSummary}
                <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 3 }}>
                  Last scan: {fmtUtcDateTime(lastScan.finishedAt)} · Trigger: <Code>{lastScan.trigger}</Code> · 24/7 loop:{' '}
                  <strong>{scanStatus?.enabled ? `ACTIVE (${Math.round((scanStatus.intervalMs || 60000) / 1000)}s)` : 'PAUSED'}</strong>
                </div>
              </div>

              {lastScan.findings.length === 0 ? (
                <div role="status" style={{ fontSize: 12.5, color: '#6ee7b7', padding: '6px 4px' }}>
                  ✓ All platform self-audit checks passed cleanly with zero open findings.
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 7, maxHeight: 240, overflowY: 'auto' }}>
                  {lastScan.findings.map((f) => (
                    <div key={f.id} className="sf-glass" style={{ borderRadius: 10, padding: '8px 11px', fontSize: 12 }}>
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                        <Badge tone={SEV_TONE[f.severity]}>{f.severity.toUpperCase()}</Badge>
                        <Badge tone={f.status === 'open' ? 'rose' : 'green'}>{f.status.toUpperCase()}</Badge>
                        <Badge tone="violet">{f.category}</Badge>
                        <strong style={{ color: '#f8fafc' }}>{f.title}</strong>
                      </div>
                      <div style={{ color: '#fda4af', marginTop: 4, fontSize: 11.5 }}>
                        <strong>Evidence:</strong> {f.evidence}
                      </div>
                      <div style={{ color: '#6ee7b7', marginTop: 2, fontSize: 11.5 }}>
                        <strong>Remediation:</strong> {f.remediation}
                      </div>
                    </div>
                  ))}
                </div>
              )}

              {scanStatus && scanStatus.history.length > 1 && (
                <div style={{ marginTop: 12, paddingTop: 10, borderTop: '1px solid rgba(148,163,184,0.14)' }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: 10.5, letterSpacing: 1.2, color: '#94a3b8', marginBottom: 6 }}>
                    <span>SELF-SCAN SCORE HISTORY ({scanStatus.history.length})</span>
                    <span>{scanStatus.history[scanStatus.history.length - 1]?.score ?? 0} → {lastScan.score}/100</span>
                  </div>
                  <div style={{ display: 'flex', gap: 3, height: 22, alignItems: 'flex-end' }}>
                    {scanStatus.history.slice(0, 16).reverse().map((h) => (
                      <div
                        key={h.scanId}
                        title={`${h.scanId} (${h.trigger}): ${h.score}/100 · ${h.checksPassed}/${h.checksRun} passed`}
                        style={{
                          flex: 1,
                          height: `${Math.max(14, Math.min(100, h.score))}%`,
                          borderRadius: '2px 2px 0 0',
                          background: h.score >= 85 ? '#34d399' : h.score >= 60 ? '#fcd34d' : '#fb7185',
                        }}
                      />
                    ))}
                  </div>
                </div>
              )}
            </>
          )}
        </Card>
      </div>
    </div>
  );
}
