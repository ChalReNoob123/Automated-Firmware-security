'use client';
import { useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Card, Empty, glassGlow } from '../components/ui';
import { SessionChip } from '../components/Gate';
import BlenderUiElement from '../components/BlenderUiElement';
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
  const [sevFilter, setSevFilter] = useState<'all' | SiemEvent['severity']>('all');
  const [query, setQuery] = useState('');
  const [verifyMsg, setVerifyMsg] = useState<{ ok: boolean; text: string } | null>(null);
  const [watchdogNotice, setWatchdogNotice] = useState('');

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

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
    setWatchdogNotice('');
    triggerHaptic('tap');
    try {
      const r = await apiFetch('/v1/ops/watchdog/check', { method: 'POST' });
      if (r.ok) {
        const j = (await r.json()) as WatchdogData;
        setWatchdog(j);
        setWatchdogNotice(
          j.healthy
            ? 'Watchdog diagnostic completed — all latency, heap, error-rate, and DB probes are within healthy bounds.'
            : `Watchdog detected ${j.incidents.length} incident(s) — review remediation actions below.`,
        );
        triggerHaptic(j.healthy ? 'success' : 'alert');
      } else {
        setWatchdogNotice(`Watchdog check returned HTTP ${r.status} (requires read:audit role).`);
      }
      await poll();
    } finally {
      setBusy(false);
    }
  };

  const verifyAuditChain = async () => {
    setBusy(true);
    setVerifyMsg(null);
    triggerHaptic('tap');
    try {
      const r = await apiFetch('/v1/ops/audit/verify');
      const j = (await r.json().catch(() => ({}))) as { intact?: boolean; checked?: number; brokenAt?: number; error?: string };
      if (!r.ok) {
        setVerifyMsg({ ok: false, text: j.error ?? `Audit verify HTTP ${r.status}` });
        return;
      }
      const intact = Boolean(j.intact);
      setChain({ intact, checked: j.checked ?? 0 });
      setVerifyMsg({
        ok: intact,
        text: intact
          ? `SIEM hash chain verified intact across ${j.checked ?? 0} linked entries.`
          : `Hash chain break detected at seq ${j.brokenAt ?? 'unknown'} (${j.checked ?? 0} checked).`,
      });
      triggerHaptic(intact ? 'success' : 'alert');
    } catch (e) {
      setVerifyMsg({ ok: false, text: (e as Error).message });
    } finally {
      setBusy(false);
    }
  };

  const filteredEvents = useMemo(() => {
    const q = query.trim().toLowerCase();
    return events.filter((e) => {
      if (sevFilter !== 'all' && e.severity !== sevFilter) return false;
      if (q && !e.event.toLowerCase().includes(q) && !e.entryHash.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [events, sevFilter, query]);

  const watchdogAdvice = useMemo(() => {
    if (!watchdog) return [];
    const items: { severity: 'rose' | 'amber' | 'green'; title: string; action: string }[] = [];
    const m = watchdog.metrics;
    if (!m.dbHealthy) {
      items.push({ severity: 'rose', title: 'Database connectivity degraded', action: 'Check PostgreSQL pool status and /ready endpoint before running scans.' });
    }
    if (m.errorRate >= 0.05) {
      items.push({ severity: 'rose', title: `Elevated 5xx error rate (${(m.errorRate * 100).toFixed(2)}%)`, action: 'Inspect Load Balancer circuits and trip failing nodes immediately.' });
    } else if (m.errorRate >= 0.01) {
      items.push({ severity: 'amber', title: `Minor error rate uptick (${(m.errorRate * 100).toFixed(2)}%)`, action: 'Review recent SIEM events for auth denials or upstream timeouts.' });
    }
    if (m.p95LatencyMs >= 400) {
      items.push({ severity: 'amber', title: `High p95 latency (${m.p95LatencyMs}ms)`, action: 'Switch Load Balancer strategy to weighted-response-time or least-connections.' });
    }
    if (m.eventLoopLagP99Ms >= 50) {
      items.push({ severity: 'amber', title: `Event-loop lag p99 at ${m.eventLoopLagP99Ms}ms`, action: 'Check concurrent firmware pipeline runs and pause unnecessary polls.' });
    }
    if (m.heapUsedMb >= 384) {
      items.push({ severity: 'amber', title: `Heap usage elevated (${m.heapUsedMb} MB)`, action: 'Flush UI caches from PerfHud and inspect long-running worker allocations.' });
    }
    if (items.length === 0) {
      items.push({ severity: 'green', title: 'All runtime invariants nominal', action: 'Keep continuous monitoring active and archive periodic SIEM evidence exports.' });
    }
    return items;
  }, [watchdog]);

  const exportSiem = (fmt: 'json' | 'ndjson') => {
    if (fmt === 'ndjson') {
      const content = filteredEvents.map((ev) => JSON.stringify(ev)).join('\n');
      downloadFile('sentinelforge-siem-events.ndjson', content, 'application/x-ndjson');
    } else {
      downloadFile(
        'sentinelforge-siem-evidence.json',
        JSON.stringify({ exportedAt: new Date().toISOString(), chain, totalEvents: filteredEvents.length, events: filteredEvents }, null, 2),
        'application/json',
      );
    }
    triggerHaptic('success');
  };

  const exportWatchdogJson = () => {
    if (!watchdog) return;
    downloadFile(
      'sentinelforge-watchdog-report.json',
      JSON.stringify({ exportedAt: new Date().toISOString(), watchdog, recommendations: watchdogAdvice }, null, 2),
      'application/json',
    );
    triggerHaptic('success');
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
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                    <BlenderUiElement id="packet-pulse" size={42} />
                    <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 2, color: '#22d3ee' }}>REAL-TIME THREAT STREAM</h2>
                  </div>
                  <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
                    <Badge tone={wsLive ? 'cyan' : 'gray'}>{wsLive ? 'WS LIVE' : 'POLLING'}</Badge>
                    {chain && (
                      <Badge tone={chain.intact ? 'green' : 'rose'}>
                        {chain.intact ? `CHAIN INTACT (${chain.checked})` : 'CHAIN COMPROMISED'}
                      </Badge>
                    )}
                    <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 9px', minHeight: 28 }} disabled={busy || signedIn !== true} onClick={() => void verifyAuditChain()}>
                      Verify Hash Chain
                    </button>
                    <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 9px', minHeight: 28 }} disabled={filteredEvents.length === 0} onClick={() => exportSiem('json')}>
                      Export JSON
                    </button>
                    <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 9px', minHeight: 28 }} disabled={filteredEvents.length === 0} onClick={() => exportSiem('ndjson')}>
                      NDJSON
                    </button>
                  </div>
                </div>
                {verifyMsg && (
                  <div role={verifyMsg.ok ? 'status' : 'alert'} style={{ marginBottom: 8, fontSize: 12, padding: '7px 11px', borderRadius: 8, color: verifyMsg.ok ? '#6ee7b7' : '#fecdd3', background: verifyMsg.ok ? 'rgba(16,185,129,0.1)' : 'rgba(244,63,94,0.1)', border: `1px solid ${verifyMsg.ok ? 'rgba(16,185,129,0.35)' : 'rgba(244,63,94,0.35)'}` }}>
                    {verifyMsg.text}
                  </div>
                )}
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
                  <>
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
                      {(['all', 'critical', 'high', 'medium', 'info'] as const).map((lv) => (
                        <button
                          key={lv}
                          type="button"
                          className={sevFilter === lv ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                          style={{ fontSize: 10.5, padding: '3px 9px', minHeight: 26 }}
                          onClick={() => setSevFilter(lv)}
                        >
                          {lv.toUpperCase()}
                        </button>
                      ))}
                      <input
                        className="sf-input"
                        aria-label="Filter SIEM events"
                        placeholder="Search event or hash…"
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        style={{ flex: '1 1 160px', fontSize: 12, padding: '5px 10px' }}
                      />
                      <span style={{ fontSize: 11, color: '#64748b', fontFamily: 'monospace' }}>
                        {filteredEvents.length}/{events.length}
                      </span>
                    </div>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 5, maxHeight: 260, overflowY: 'auto', fontFamily: 'monospace', fontSize: 11.5 }}>
                      {filteredEvents.slice(0, MAX_SIEM_EVENTS).map((ev) => (
                        <div key={ev.seq} style={{ display: 'flex', gap: 8, alignItems: 'center', padding: '5px 8px', borderRadius: 6, background: 'rgba(15,23,42,0.55)' }}>
                          <Badge tone={ev.severity === 'critical' ? 'rose' : ev.severity === 'high' ? 'amber' : 'gray'}>{ev.severity.toUpperCase()}</Badge>
                          <span style={{ flex: 1, color: '#e2e8f0' }}>{ev.event}</span>
                          <span style={{ color: '#64748b' }}>#{ev.seq} · {ev.entryHash.slice(0, 8)}</span>
                        </div>
                      ))}
                    </div>
                  </>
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
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10, gap: 8, flexWrap: 'wrap' }}>
                  <h2 style={{ margin: 0, fontSize: 13, letterSpacing: 2, color: '#a855f7' }}>24/7 WORKFLOW WATCHDOG</h2>
                  <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                    {watchdog && <Badge tone={watchdog.healthy ? 'green' : 'rose'}>{watchdog.healthy ? 'HEALTHY' : 'INCIDENT'}</Badge>}
                    <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '5px 10px' }} onClick={() => void runCheck()} disabled={busy || signedIn !== true}>
                      {busy ? 'Checking…' : 'Run Diagnostic'}
                    </button>
                    <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '5px 10px' }} onClick={exportWatchdogJson} disabled={!watchdog}>
                      Export (.json)
                    </button>
                  </div>
                </div>
                {watchdogNotice && (
                  <div role="status" style={{ marginBottom: 10, fontSize: 12, color: '#cbd5e1', padding: '7px 11px', borderRadius: 8, background: 'rgba(168,85,247,0.1)', border: '1px solid rgba(168,85,247,0.3)' }}>
                    {watchdogNotice}
                  </div>
                )}
                {signedIn === false ? (
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', padding: '12px 4px' }}>
                    <span style={{ fontSize: 12.5, color: '#94a3b8' }}>Sign in to inspect 24/7 workflow watchdog diagnostics.</span>
                    <SessionChip signedIn={false} cta="Sign in for Watchdog" />
                  </div>
                ) : !watchdog ? (
                  <Empty title="Probing watchdog…" hint="24/7 workflow telemetry loads here." />
                ) : (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(150px, 1fr))', gap: 8, fontFamily: 'monospace', fontSize: 12 }}>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>p95 Latency: <b>{watchdog.metrics.p95LatencyMs}ms</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Loop Lag p99: <b>{watchdog.metrics.eventLoopLagP99Ms}ms</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Heap / RSS: <b>{watchdog.metrics.heapUsedMb}/{watchdog.metrics.rssMb} MB</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Error Rate: <b>{(watchdog.metrics.errorRate * 100).toFixed(2)}%</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>DB Pool: <b style={{ color: watchdog.metrics.dbHealthy ? '#6ee7b7' : '#fda4af' }}>{watchdog.metrics.dbHealthy ? 'HEALTHY' : 'DEGRADED'} ({watchdog.metrics.poolMode})</b></div>
                      <div style={{ padding: 8, borderRadius: 8, background: 'rgba(15,23,42,0.55)' }}>Requests Seen: <b>{watchdog.metrics.totalRequests}</b></div>
                    </div>

                    <div style={{ marginTop: 12, display: 'grid', gap: 6 }}>
                      <div style={{ fontSize: 10.5, letterSpacing: 1.4, color: '#94a3b8', fontWeight: 700 }}>ACTIONABLE DIAGNOSTICS &amp; REMEDIATION</div>
                      {watchdogAdvice.map((item, i) => (
                        <div key={i} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', padding: '7px 10px', borderRadius: 8, background: 'rgba(2,6,23,0.55)', border: '1px solid rgba(148,163,184,0.14)', fontSize: 12 }}>
                          <Badge tone={item.severity}>{item.severity === 'green' ? 'OK' : item.severity === 'amber' ? 'WARN' : 'ACTION'}</Badge>
                          <strong style={{ color: '#f8fafc' }}>{item.title}</strong>
                          <span style={{ color: '#94a3b8' }}>— {item.action}</span>
                        </div>
                      ))}
                    </div>

                    {watchdog.incidents.length > 0 && (
                      <div style={{ marginTop: 12, display: 'grid', gap: 6 }}>
                        <div style={{ fontSize: 10.5, letterSpacing: 1.4, color: '#fda4af', fontWeight: 700 }}>
                          INCIDENT TIMELINE ({watchdog.incidents.length})
                        </div>
                        <div style={{ display: 'grid', gap: 5, maxHeight: 190, overflowY: 'auto' }}>
                          {watchdog.incidents.map((inc) => (
                            <div key={inc.id} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', padding: '6px 9px', borderRadius: 7, background: 'rgba(127,29,29,0.18)', border: '1px solid rgba(244,63,94,0.28)', fontSize: 11.5, fontFamily: 'monospace' }}>
                              <Badge tone={inc.severity === 'critical' ? 'rose' : 'amber'}>{inc.severity.toUpperCase()}</Badge>
                              <span style={{ color: '#e2e8f0' }}>{inc.category}</span>
                              <span style={{ color: '#fecdd3', flex: 1 }}>{inc.summary}</span>
                              <span style={{ color: '#94a3b8' }}>{inc.at.slice(11, 19)}Z</span>
                            </div>
                          ))}
                        </div>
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
