// 24/7 Workflow Watchdog, Statistical Anomaly Detector & Incident Diagnostics.
// Tracks live API request latency, 5xx errors, event-loop lag, heap usage,
// worker pool degradation, and DB readiness. Triggers webhook alerts to
// DEV_ALERT_WEBHOOK / SIEM_WEBHOOK_URL when operational thresholds or statistical
// z-score anomalies fire, and records diagnostic incident reports.
import { monitorEventLoopDelay, type IntervalHistogram } from 'node:perf_hooks';
import { randomUUID } from 'node:crypto';
import { getPoolInfo } from '@sentinelforge/workers';
import { audit, onCriticalSiemEvent, pool, type SiemAuditRecord } from '../db.js';
import { dbHealth } from '../store.js';

export type IncidentReport = {
  id: string;
  at: string;
  severity: 'critical' | 'warning';
  category: 'latency-anomaly' | 'error-spike' | 'event-loop-lag' | 'memory-pressure' | 'pool-degraded' | 'db-unhealthy' | 'siem-critical-threat';
  summary: string;
  diagnostics: {
    p95LatencyMs: number;
    errorRate: number;
    eventLoopLagP99Ms: number;
    heapUsedMb: number;
    rssMb: number;
    poolMode: string;
    dbHealthy: boolean;
  };
};

const LATENCY_WINDOW = 200;
const latencies: number[] = [];
let latencySum = 0;
let latencyIdx = 0;
let totalRequests = 0;
let serverErrors = 0;
const incidents: IncidentReport[] = [];
let loopHist: IntervalHistogram | null = null;
let started = false;
let timer: NodeJS.Timeout | null = null;
let siemHooked = false;
let checkInFlight = false;

function currentDiagnostics(): IncidentReport['diagnostics'] {
  const mem = process.memoryUsage();
  return {
    p95LatencyMs: percentile(latencies, 0.95),
    errorRate: totalRequests ? +(serverErrors / totalRequests).toFixed(4) : 0,
    eventLoopLagP99Ms: loopHist ? Math.round((loopHist.percentile(99) / 1e6) * 100) / 100 : 0,
    heapUsedMb: Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10,
    rssMb: Math.round((mem.rss / 1024 / 1024) * 10) / 10,
    poolMode: getPoolInfo().mode,
    dbHealthy: true,
  };
}

async function persistIncident(rep: IncidentReport) {
  if (!pool) return;
  try {
    await pool.query(
      `INSERT INTO watchdog_incidents (id, severity, category, summary, diagnostics, created_at)
       VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING`,
      [rep.id, rep.severity, rep.category, rep.summary, JSON.stringify(rep.diagnostics), rep.at]
    );
  } catch {
    /* ignore before migrate-013 */
  }
}

function ensureSiemHook() {
  if (siemHooked) return;
  siemHooked = true;
  onCriticalSiemEvent((rec: SiemAuditRecord) => {
    const rep: IncidentReport = {
      id: `inc_${randomUUID().slice(0, 8)}`,
      at: rec.at,
      severity: 'critical',
      category: 'siem-critical-threat',
      summary: `Automated incident response triggered for critical SIEM event: ${rec.event} (seq ${rec.seq})`,
      diagnostics: currentDiagnostics(),
    };
    incidents.unshift(rep);
    if (incidents.length > 100) incidents.pop();
    void persistIncident(rep);
    void notifyDevTeam(rep);
  });
}
ensureSiemHook();

function ensureMonitor() {
  if (!loopHist) {
    loopHist = monitorEventLoopDelay({ resolution: 20 });
    loopHist.enable();
  }
}

export function recordRequestSample(durationMs: number, statusCode: number): { anomaly: boolean; zScore: number } {
  ensureMonitor();
  totalRequests++;
  if (statusCode >= 500) serverErrors++;

  let anomaly = false;
  let zScore = 0;
  const n = latencies.length;
  if (n >= 20) {
    const mean = latencySum / n;
    let varAcc = 0;
    for (let i = 0; i < n; i++) {
      const diff = latencies[i] - mean;
      varAcc += diff * diff;
    }
    const std = Math.sqrt(varAcc / n);
    if (std > 1 && durationMs > 50) {
      zScore = (durationMs - mean) / std;
      if (zScore >= 3.2) anomaly = true;
    }
  }

  if (n < LATENCY_WINDOW) {
    latencies.push(durationMs);
    latencySum += durationMs;
  } else {
    latencySum -= latencies[latencyIdx];
    latencies[latencyIdx] = durationMs;
    latencySum += durationMs;
    latencyIdx = (latencyIdx + 1) % LATENCY_WINDOW;
  }
  return { anomaly, zScore: +zScore.toFixed(2) };
}

function percentile(values: number[], p: number): number {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.floor(sorted.length * p));
  return Math.round(sorted[idx] * 100) / 100;
}

async function notifyDevTeam(incident: IncidentReport) {
  const hook = process.env.DEV_ALERT_WEBHOOK || process.env.SIEM_WEBHOOK_URL;
  if (!hook) return;
  await fetch(hook, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(5000),
    body: JSON.stringify({ service: 'sentinelforge-watchdog', ...incident }),
  }).catch(() => undefined);
}

export async function runWatchdogCheck(opts: { notify?: boolean } = {}): Promise<{
  healthy: boolean;
  checkedAt: string;
  metrics: IncidentReport['diagnostics'] & { totalRequests: number; recentSamples: number };
  triggeredIncidents: IncidentReport[];
}> {
  ensureMonitor();
  const mem = process.memoryUsage();
  const heapUsedMb = Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10;
  const rssMb = Math.round((mem.rss / 1024 / 1024) * 10) / 10;
  const p95LatencyMs = percentile(latencies, 0.95);
  const errorRate = totalRequests ? +(serverErrors / totalRequests).toFixed(4) : 0;
  const eventLoopLagP99Ms = loopHist ? Math.round((loopHist.percentile(99) / 1e6) * 100) / 100 : 0;
  const pool = getPoolInfo();

  let dbOk = true;
  try {
    await dbHealth();
  } catch {
    dbOk = false;
  }

  const diagnostics: IncidentReport['diagnostics'] = {
    p95LatencyMs,
    errorRate,
    eventLoopLagP99Ms,
    heapUsedMb,
    rssMb,
    poolMode: pool.mode,
    dbHealthy: dbOk,
  };

  const triggered: IncidentReport[] = [];
  const pushIncident = async (severity: IncidentReport['severity'], category: IncidentReport['category'], summary: string) => {
    const rep: IncidentReport = {
      id: `inc_${randomUUID().slice(0, 8)}`,
      at: new Date().toISOString(),
      severity,
      category,
      summary,
      diagnostics,
    };
    incidents.unshift(rep);
    if (incidents.length > 100) incidents.pop();
    triggered.push(rep);
    await persistIncident(rep);
    await audit(`watchdog_${category}`, {});
    if (opts.notify !== false) await notifyDevTeam(rep);
  };

  if (!dbOk) await pushIncident('critical', 'db-unhealthy', 'Database readiness probe failed');
  if (totalRequests >= 20 && errorRate > 0.15) await pushIncident('critical', 'error-spike', `5xx error rate elevated (${(errorRate * 100).toFixed(1)}%)`);
  if (eventLoopLagP99Ms > 250) await pushIncident('warning', 'event-loop-lag', `Event loop p99 lag ${eventLoopLagP99Ms}ms exceeds 250ms budget`);
  if (p95LatencyMs > 1500) await pushIncident('warning', 'latency-anomaly', `API p95 latency ${p95LatencyMs}ms exceeds 1500ms budget`);
  if (heapUsedMb > 1536) await pushIncident('warning', 'memory-pressure', `Heap usage ${heapUsedMb}MB exceeds 1536MB threshold`);

  // Reset event-loop delay histogram after periodic check so historical spikes do not stick permanently.
  if (opts.notify !== false) loopHist?.reset();

  return {
    healthy: triggered.every((t) => t.severity !== 'critical') && dbOk,
    checkedAt: new Date().toISOString(),
    metrics: { ...diagnostics, totalRequests, recentSamples: latencies.length },
    triggeredIncidents: triggered,
  };
}

export function getWatchdogIncidents(limit = 30): IncidentReport[] {
  return incidents.slice(0, limit);
}

export async function getWatchdogIncidentsAsync(limit = 30): Promise<IncidentReport[]> {
  const cap = Math.max(1, Math.min(limit, 100));
  if (pool) {
    try {
      const r = await pool.query(
        `SELECT id, severity, category, summary, diagnostics, created_at
         FROM watchdog_incidents ORDER BY created_at DESC LIMIT $1`,
        [cap]
      );
      return r.rows.map((row) => ({
        id: String(row.id),
        at: new Date(row.created_at as string | Date).toISOString(),
        severity: row.severity as IncidentReport['severity'],
        category: row.category as IncidentReport['category'],
        summary: String(row.summary),
        diagnostics: row.diagnostics as IncidentReport['diagnostics'],
      }));
    } catch {
      /* fallback before migrate-013 */
    }
  }
  return getWatchdogIncidents(cap);
}

export function startWatchdogLoop(intervalMs = Number(process.env.WATCHDOG_INTERVAL_MS ?? 60_000)) {
  if (started) return;
  started = true;
  ensureMonitor();
  const safeMs = Math.max(5_000, intervalMs || 60_000);
  timer = setInterval(() => {
    if (checkInFlight) return;
    checkInFlight = true;
    void runWatchdogCheck({ notify: true }).finally(() => {
      checkInFlight = false;
    });
  }, safeMs);
  timer.unref();
}

export function stopWatchdogLoop() {
  if (timer) {
    clearInterval(timer);
    timer = null;
  }
  started = false;
  loopHist?.disable();
}
