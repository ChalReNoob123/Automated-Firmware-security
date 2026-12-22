// Real-Time API Endpoint Monitoring & Automated Threat Detection Middleware.
//
// Attached across all /v1/* routes:
//   - Records per-endpoint counts, 2xx/4xx/5xx ratios, average/p95 latency, payload sizes
//   - Detects SQLi, XSS, path traversal, command-injection, SSRF, and reverse-engineering scanner signatures
//   - Uses salted SHA-256 IP hashes (never stores raw client IPs in telemetry or ledger)
//   - Automatically feeds AI Threat Defense -> isolates compromised nodes & traps unauthenticated scanners
import { createHash, randomBytes } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { evaluateThreatSignal } from '../services/aiThreatDefense.js';
import { isClientTrapped, issueChallenge, trapClient } from '../services/tarpitLabyrinth.js';

type EndpointStatInternal = {
  key: string;
  method: string;
  route: string;
  requests: number;
  status2xx: number;
  status4xx: number;
  status5xx: number;
  flagged: number;
  bytesIn: number;
  latencies: number[];
  lastSeenAt: string;
};

const ipSalt = randomBytes(24);
const statsMap = new Map<string, EndpointStatInternal>();
const authFailuresByClient = new Map<string, { count: number; windowStart: number }>();
const recentEvents: {
  at: string;
  method: string;
  route: string;
  statusCode: number;
  latencyMs: number;
  clientHash: string;
  probeTags: string[];
}[] = [];

const MAX_ENDPOINTS = 120;
const MAX_EVENTS = 80;
const MAX_LATENCY_SAMPLES = 60;

// Strictly linear-time regexes (no nested quantifiers / zero ReDoS risk)
const SQLI_RE = /union\s+select|or\s+1=1|information_schema|drop\s+table/i;
const XSS_RE = /<script\b|javascript:|onerror=|onload=/i;
const TRAVERSAL_RE = /\.\.\/|\.\.\\|%2e%2e/i;
const CMD_RE = /;\s*(?:cat|ls|id|whoami|curl|wget)\b|\$\([^)]{1,40}\)/i;
const SSRF_RE = /169\.254\.169\.254|metadata\.google\.internal/i;
const SCANNER_UA_RE = /\b(sqlmap|nikto|nmap|masscan|acunetix|dirbuster|gobuster|ffuf|wfuzz|nuclei|hydra)\b/i;
const RE_PROBE_PATH_RE = /\.(map|env|git|bak|sql|swp)$|__debug__|sourceMapping|\/heapdump/i;

function hashClientIp(ip: string): string {
  return createHash('sha256').update(ipSalt).update(ip || 'unknown').digest('hex').slice(0, 16);
}

function normalizeRoute(path: string): string {
  // Collapse UUIDs/hex ids/numeric segments so stats stay bounded
  return path
    .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi, '/:id')
    .replace(/\/[0-9a-f]{16,}/gi, '/:hash')
    .replace(/\/\d{2,}/g, '/:num')
    .slice(0, 96);
}

function detectProbeTags(req: Request): string[] {
  const tags: string[] = [];
  const rawUrl = (req.originalUrl || req.url || '').slice(0, 2048);
  const ua = String(req.headers['user-agent'] ?? '').slice(0, 256);

  if (SQLI_RE.test(rawUrl)) tags.push('sqli-probe');
  if (XSS_RE.test(rawUrl)) tags.push('xss-probe');
  if (TRAVERSAL_RE.test(rawUrl)) tags.push('traversal-probe');
  if (CMD_RE.test(rawUrl)) tags.push('cmd-probe');
  if (SSRF_RE.test(rawUrl)) tags.push('ssrf-probe');
  if (SCANNER_UA_RE.test(ua)) tags.push('scanner-ua');
  if (RE_PROBE_PATH_RE.test(rawUrl)) tags.push('re-probe');

  return tags;
}

function percentile(values: number[], p: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * p) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

export function endpointMonitorMiddleware(req: Request, res: Response, next: NextFunction) {
  const fullPath = `${req.baseUrl || ''}${req.path || ''}` || req.originalUrl.split('?')[0] || '/';
  const clientHash = hashClientIp(req.ip ?? '');
  const hasAuthHeader = Boolean(req.headers.authorization?.startsWith('Bearer '));
  const isDefenseChallenge = fullPath.startsWith('/v1/defense/challenge');
  const isDefenseAdmin = fullPath.startsWith('/v1/defense');

  // Redirect already-trapped unauthenticated scanners directly into the endless stateless puzzle
  if (!hasAuthHeader && !isDefenseChallenge && !isDefenseAdmin && isClientTrapped(clientHash)) {
    return res.status(429).json(issueChallenge({ clientHash, depth: 0 }));
  }

  const probeTags = detectProbeTags(req);
  const contentLen = Number(req.headers['content-length'] ?? 0) || 0;
  const t0 = performance.now();

  if (probeTags.length > 0 && !hasAuthHeader && !isDefenseAdmin) {
    // High-confidence unauthenticated scanner/RE probe -> trap client in labyrinth & trigger AI defense
    trapClient(clientHash, probeTags.join(','));
    evaluateThreatSignal({
      source: 'endpoint-monitor',
      route: normalizeRoute(fullPath),
      method: req.method,
      statusCode: 429,
      latencyMs: 1,
      clientHash,
      nodeId: typeof res.getHeader('x-lb-node') === 'string' ? (res.getHeader('x-lb-node') as string) : undefined,
      probeTags,
    });
    return res.status(429).json(issueChallenge({ clientHash, depth: 0 }));
  }

  res.once('finish', () => {
    const ms = Math.round((performance.now() - t0) * 100) / 100;
    const norm = normalizeRoute(fullPath);
    const key = `${req.method} ${norm}`;
    let stat = statsMap.get(key);
    if (!stat) {
      if (statsMap.size >= MAX_ENDPOINTS) {
        const oldest = statsMap.keys().next().value;
        if (oldest) statsMap.delete(oldest);
      }
      stat = {
        key,
        method: req.method,
        route: norm,
        requests: 0,
        status2xx: 0,
        status4xx: 0,
        status5xx: 0,
        flagged: 0,
        bytesIn: 0,
        latencies: [],
        lastSeenAt: new Date().toISOString(),
      };
      statsMap.set(key, stat);
    }

    stat.requests += 1;
    stat.bytesIn += Math.max(0, contentLen);
    stat.lastSeenAt = new Date().toISOString();
    if (res.statusCode >= 500) stat.status5xx += 1;
    else if (res.statusCode >= 400) stat.status4xx += 1;
    else if (res.statusCode >= 200) stat.status2xx += 1;
    if (probeTags.length > 0) stat.flagged += 1;
    stat.latencies.push(ms);
    if (stat.latencies.length > MAX_LATENCY_SAMPLES) stat.latencies.shift();

    let authFailureBurst = 0;
    if (res.statusCode === 401 || res.statusCode === 403) {
      const now = Date.now();
      const prev = authFailuresByClient.get(clientHash);
      if (!prev || now - prev.windowStart > 60_000) {
        authFailuresByClient.set(clientHash, { count: 1, windowStart: now });
        authFailureBurst = 1;
      } else {
        prev.count += 1;
        authFailureBurst = prev.count;
      }
    }

    const tags = [...probeTags];
    if (authFailureBurst >= 6) tags.push('auth-burst');

    if (tags.length > 0 || res.statusCode >= 500) {
      recentEvents.unshift({
        at: stat.lastSeenAt,
        method: req.method,
        route: norm,
        statusCode: res.statusCode,
        latencyMs: ms,
        clientHash,
        probeTags: tags,
      });
      if (recentEvents.length > MAX_EVENTS) recentEvents.pop();
    }

    if (tags.length > 0 || authFailureBurst >= 8) {
      evaluateThreatSignal({
        source: 'endpoint-monitor',
        route: norm,
        method: req.method,
        statusCode: res.statusCode,
        latencyMs: ms,
        clientHash,
        nodeId: typeof res.getHeader('x-lb-node') === 'string' ? (res.getHeader('x-lb-node') as string) : undefined,
        probeTags: tags,
        authFailureBurst,
      });
    }
  });

  next();
}

export function getEndpointMonitorStatus() {
  const endpoints = [...statsMap.values()]
    .map((s) => ({
      key: s.key,
      method: s.method,
      route: s.route,
      requests: s.requests,
      status2xx: s.status2xx,
      status4xx: s.status4xx,
      status5xx: s.status5xx,
      flagged: s.flagged,
      bytesIn: s.bytesIn,
      avgLatencyMs: s.latencies.length ? Math.round((s.latencies.reduce((a, b) => a + b, 0) / s.latencies.length) * 100) / 100 : 0,
      p95LatencyMs: percentile(s.latencies, 0.95),
      lastSeenAt: s.lastSeenAt,
    }))
    .sort((a, b) => b.requests - a.requests);

  const totals = endpoints.reduce(
    (acc, e) => {
      acc.requests += e.requests;
      acc.status2xx += e.status2xx;
      acc.status4xx += e.status4xx;
      acc.status5xx += e.status5xx;
      acc.flagged += e.flagged;
      return acc;
    },
    { requests: 0, status2xx: 0, status4xx: 0, status5xx: 0, flagged: 0 },
  );

  return {
    monitoredEndpointCount: endpoints.length,
    totals,
    endpoints: endpoints.slice(0, 50),
    recentEvents: recentEvents.slice(0, 30),
  };
}
