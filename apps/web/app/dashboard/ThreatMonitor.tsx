'use client';
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Card, Empty, glassGlow } from '../components/ui';
import { SessionChip } from '../components/Gate';
import SelfScanAndBalancerPanel from '../components/SelfScanAndBalancerPanel';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import ManualCommandPanel from '../components/ManualCommandPanel';
import { API_URL, apiFetch, getAccess } from '../lib/auth';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { triggerHaptic } from '../lib/xrControls';

export const MAX_SIEM_EVENTS = 60;

type SiemEvent = {
  seq: number;
  event: string;
  severity: 'critical' | 'high' | 'medium' | 'info';
  at: string;
  entryHash: string;
};

type WatchdogData = {
  healthy: boolean;
  checkedAt: string;
  metrics: {
    p95LatencyMs: number;
    errorRate: number;
    eventLoopLagP99Ms: number;
    heapUsedMb: number;
    rssMb: number;
    poolMode: string;
    dbHealthy: boolean;
    totalRequests: number;
  };
  incidents: { id: string; at: string; severity: string; category: string; summary: string }[];
};

const SEV_WEIGHT: Record<SiemEvent['severity'], number> = {
  info: 20,
  medium: 48,
  high: 78,
  critical: 100,
};

export default function ThreatMonitor() {
  const reduced = useSafeReducedMotion();
  const gradId = `sf-siem-${useId().replace(/:/g, '')}`;
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [events, setEvents] = useState<SiemEvent[]>([]);
  const [chain, setChain] = useState<{ intact: boolean; checked: number } | null>(null);
  const [watchdog, setWatchdog] = useState<WatchdogData | null>(null);
  const [wsLive, setWsLive] = useState(false);
  const [busy, setBusy] = useState(false);

  const poll = useCallback(async () => {
    const tok = await getAccess();
    if (!tok) {
      setSignedIn(false);
      return;
    }
    setSignedIn(true);
    const [sr, wr] = await Promise.all([
      apiFetch(`/v1/ops/siem/stream?limit=${MAX_SIEM_EVENTS}`).then((r) => (r.ok ? r.json() : null)).catch(() => null),
      apiFetch('/v1/ops/watchdog/status').then((r) => (r.ok ? r.json() : null)).catch(() => null),
    ]);
    if (sr) {
      setEvents(((sr.events ?? []) as SiemEvent[]).slice(0, MAX_SIEM_EVENTS));
      setChain(sr.chain ?? null);
    }
    if (wr) setWatchdog(wr as WatchdogData);
  }, []);

  const wsLiveRef = useRef(false);
  wsLiveRef.current = wsLive;

  useEffect(() => {
    void poll();
    let ws: WebSocket | null = null;
    let alive = true;
    void getAccess().then((tok) => {
      if (!alive) return;
      if (!tok) {
        setSignedIn(false);
        return;
      }
      setSignedIn(true);
      if (typeof WebSocket === 'undefined' || /vercel\.app/i.test(API_URL)) return;
      try {
        const wsBase = API_URL.replace(/^http/i, 'ws');
        ws = new WebSocket(`${wsBase}/v1/ops/ws?token=${encodeURIComponent(tok)}`);
        ws.onopen = () => { if (alive) setWsLive(true); };
        ws.onerror = () => { if (alive) setWsLive(false); };
        ws.onclose = () => { if (alive) setWsLive(false); };
        ws.onmessage = (ev) => {
          try {
            const msg = JSON.parse(String(ev.data)) as { type?: string; event?: SiemEvent };
            if (msg.type === 'siem.event' && msg.event) {
              setEvents((prev) => [msg.event!, ...prev.filter((e) => e.seq !== msg.event!.seq)].slice(0, MAX_SIEM_EVENTS));
              if (msg.event.severity === 'critical') triggerHaptic('alert');
            }
          } catch {
            /* ignore malformed frame */
          }
        };
      } catch {
        /* fallback to polling */
      }
    });
    const iv = setInterval(() => {
      if (document.visibilityState === 'visible' && !wsLiveRef.current) void poll();
    }, 15_000);
    return () => {
      alive = false;
      clearInterval(iv);
      ws?.close();
    };
  }, [poll]);

  const runCheck = async () => {
    setBusy(true);
    triggerHaptic('tap');
    try {
      const r = await apiFetch('/v1/ops/watchdog/check', { method: 'POST' });
      if (r.ok) {
        const j = (await r.json()) as WatchdogData;
        setWatchdog(j);
        triggerHaptic(j.healthy ? 'success' : 'alert');
      }
      await poll();
    } finally {
      setBusy(false);
    }
  };

  const { criticals, coords, points, areaPoints } = useMemo(() => {
    const crits = events.filter((e) => e.severity === 'critical' || e.severity === 'high');
    const ordered = [...events].reverse();
    const cs = ordered.length
      ? ordered.map((e, i) => ({
          x: ordered.length === 1 ? 280 : (i / (ordered.length - 1)) * 560,
          y: 94 - (SEV_WEIGHT[e.severity] / 100) * 78,
          ev: e,
        }))
      : [
          { x: 0, y: 88, ev: null },
          { x: 560, y: 88, ev: null },
        ];
    const pts = cs.map((c) => `${c.x.toFixed(1)},${c.y.toFixed(1)}`);
    return { criticals: crits, coords: cs, points: pts, areaPoints: `0,104 ${pts.join(' ')} 560,104` };
  }, [events]);

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
      {criticals.length > 0 && (
        <motion.div
          role="alert"
          initial={reduced ? false : { opacity: 0, y: -8 }}
          animate={{ opacity: 1, y: 0 }}
          transition={reduced ? { duration: 0 } : undefined}
          className="sf-glass"
          onPointerMove={glassGlow}
          style={{
            borderRadius: 12,
            padding: '12px 16px',
            borderColor: 'rgba(244,63,94,0.45)',
            display: 'flex',
            gap: 12,
            alignItems: 'center',
            flexWrap: 'wrap',
          }}
        >
          <Badge tone="rose">AI ANOMALY &amp; SIEM ALERT</Badge>
          <span style={{ fontSize: 13, color: '#fecdd3', flex: 1 }}>
            {criticals.length} elevated threat/anomaly event(s) in active SIEM window — latest: <code>{criticals[0].event}</code>
          </span>
          <a href="/attacks" className="sf-btn" style={{ fontSize: 11 }}>Investigate in Attack Sim →</a>
        </motion.div>
      )}

      <MultiPageWorkspace
        label="Telemetry & operations views"
        pages={[
          {
            id: 'siem',
            label: 'SIEM Stream',
            badge: events.length,
            summary: 'Live hash-chained SIEM event stream and WebSocket anomaly timeline.',
            render: () => (
              <Card style={{ marginTop: 0 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 8, gap: 8, flexWrap: 'wrap' }}>
                  <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 2, color: '#22d3ee' }}>REAL-TIME THREAT STREAM</h2>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <Badge tone={wsLive ? 'cyan' : 'gray'}>{wsLive ? 'WS LIVE' : 'POLLING'}</Badge>
                    {chain && (
                      <Badge tone={chain.intact ? 'green' : 'rose'}>
                        {chain.intact ? `CHAIN INTACT (${chain.checked})` : 'CHAIN COMPROMISED'}
                      </Badge>
                    )}
                  </div>
                </div>
                <div className="sf-telemetry-3d-frame" style={{ marginBottom: 10 }}>
                  <div className="sf-telemetry-3d-grid" aria-hidden />
                  <svg width="100%" height={108} viewBox="0 0 560 108" preserveAspectRatio="none" style={{ display: 'block', position: 'relative', zIndex: 1 }}>
                    <defs>
                      <linearGradient id={gradId} x1="0" y1="0" x2="0" y2="1">
                        <stop offset="0%" stopColor="#f43f5e" stopOpacity="0.46" />
                        <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.04" />
                      </linearGradient>
                    </defs>
                    <polygon fill={`url(#${gradId})`} points={areaPoints} />
                    <polyline fill="none" stroke="#f43f5e" strokeWidth="2.4" strokeLinecap="round" strokeLinejoin="round" points={points.join(' ')} />
                    {coords.map((c, idx) =>
                      c.ev ? (
                        <circle
                          key={c.ev.seq}
                          cx={c.x}
                          cy={c.y}
                          r={c.ev.severity === 'critical' ? 4 : 2.6}
                          fill={c.ev.severity === 'critical' ? '#fb7185' : c.ev.severity === 'high' ? '#fcd34d' : '#22d3ee'}
                        >
                          <title>{`#${idx + 1} ${c.ev.event} (${c.ev.severity})`}</title>
                        </circle>
                      ) : null
                    )}
                  </svg>
                </div>
                {signedIn === false ? (
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', padding: '12px 4px' }}>
                    <span style={{ fontSize: 12.5, color: '#94a3b8' }}>Sign in to stream live SIEM hash-chain events.</span>
                    <SessionChip signedIn={false} cta="Sign in for SIEM" />
                  </div>
                ) : events.length === 0 ? (
                  <Empty title="No SIEM events yet" hint="Auth, firmware uploads, update verification, and audits stream here automatically." />
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 5, maxHeight: 240, overflowY: 'auto', fontFamily: 'monospace', fontSize: 11.5 }}>
                    {events.slice(0, 12).map((ev) => (
                      <div key={ev.seq} style={{ display: 'flex', gap: 8, alignItems: 'center', padding: '5px 8px', borderRadius: 6, background: 'rgba(15,23,42,0.55)' }}>
                        <Badge tone={ev.severity === 'critical' ? 'rose' : ev.severity === 'high' ? 'amber' : 'gray'}>{ev.severity.toUpperCase()}</Badge>
                        <span style={{ flex: 1, color: '#e2e8f0' }}>{ev.event}</span>
                        <span style={{ color: '#64748b' }}>{ev.entryHash.slice(0, 8)}</span>
                      </div>
                    ))}
                  </div>
                )}
              </Card>
            ),
          },
          {
            id: 'watchdog',
            label: '24/7 Watchdog',
            badge: watchdog ? (watchdog.healthy ? 'OK' : 'ALERT') : undefined,
            summary: 'Continuous workflow watchdog latency, event-loop lag, heap/RSS memory budget, and incidents.',
            render: () => (
              <Card style={{ marginTop: 0 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 2, color: '#a855f7' }}>24/7 WORKFLOW WATCHDOG</h2>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                    {watchdog && <Badge tone={watchdog.healthy ? 'green' : 'rose'}>{watchdog.healthy ? 'HEALTHY' : 'INCIDENT'}</Badge>}
                    <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '5px 10px' }} onClick={() => void runCheck()} disabled={busy || signedIn !== true}>
                      {busy ? 'Checking…' : 'Run Diagnostic'}
                    </button>
                  </div>
                </div>
                {signedIn === false ? (
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', padding: '12px 4px' }}>
                    <span style={{ fontSize: 12.5, color: '#94a3b8' }}>Sign in to inspect 24/7 workflow watchdog diagnostics.</span>
                    <SessionChip signedIn={false} cta="Sign in for Watchdog" />
                  </div>
                ) : !watchdog ? (
                  <Empty title="Probing watchdog…" hint="24/7 workflow telemetry loads here." />
                ) : (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(2, 1fr)', gap: 8, fontFamily: 'monospace', fontSize: 12 }}>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>p95 Latency: <b>{watchdog.metrics.p95LatencyMs}ms</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Loop Lag p99: <b>{watchdog.metrics.eventLoopLagP99Ms}ms</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Heap / RSS: <b>{watchdog.metrics.heapUsedMb}/{watchdog.metrics.rssMb} MB</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Error Rate: <b>{(watchdog.metrics.errorRate * 100).toFixed(2)}%</b></div>
                    </div>
                    {watchdog.incidents.length > 0 && (
                      <div style={{ marginTop: 8, fontSize: 12, color: '#fca5a5', fontFamily: 'monospace' }}>
                        Latest incident [{watchdog.incidents[0].severity}]: {watchdog.incidents[0].summary}
                      </div>
                    )}
                  </>
                )}
              </Card>
            ),
          },
          {
            id: 'balancer',
            label: 'Load Balancer & Self-Scan',
            summary: 'Multi-node circuit-breaker routing, worker pool telemetry, and 24/7 platform self-scanner findings.',
            render: () => <SelfScanAndBalancerPanel />,
          },
          {
            id: 'cli',
            label: 'Manual Telemetry CLI',
            category: 'CLI',
            tone: 'neutral',
            summary: 'Copyable curl commands to inspect SIEM chain integrity, Watchdog health, Load Balancer nodes, and Self-Scan.',
            render: () => <ManualCommandPanel compact moduleKey="telemetry" />,
          },
        ]}
      />
    </div>
  );
}
