// Continuous 24/7 Security Self-Scanner:
// Audits the running SentinelForge API itself across 7 security domains
// (headers-csp, auth-secrets, cors-origin, rate-limit, route-rbac, siem-integrity,
// seeded-vuln-probe), redacts any sensitive tokens in evidence, logs detections
// to the SIEM audit chain, and maintains a bounded history ring (max 30).
import { randomUUID } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import type { Express } from 'express';
import { getPoolInfo } from '@sentinelforge/workers';
import { audit, verifyAuditChain, verifyAuditChainAsync } from '../db.js';
import { firmwareEncryptionConfigured } from '../firmwareCrypto.js';
import { requireAuth } from '../middleware/rbac.js';
import { getSecurityTelemetry } from '../middleware/security.js';
import { dbHealth } from '../store.js';

export type SelfScanSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type SelfScanCategory =
  | 'headers-csp'
  | 'auth-secrets'
  | 'cors-origin'
  | 'route-rbac'
  | 'rate-limit'
  | 'siem-integrity'
  | 'runtime-health'
  | 'seeded-vuln-probe';

export type SelfScanFinding = {
  id: string;
  checkId: string;
  category: SelfScanCategory;
  severity: SelfScanSeverity;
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
  score: number; // 0..100
  status: 'secure' | 'warnings' | 'vulnerable';
  checksRun: number;
  checksPassed: number;
  findings: SelfScanFinding[];
  processSummary: string;
};

export type SelfScanProbeOverrides = {
  disableCsp?: boolean;
  enableXPoweredBy?: boolean;
  weakSecret?: boolean;
  missingEncKey?: boolean;
  wildcardCors?: boolean;
  allowedOriginsOverride?: string;
  disableRateLimit?: boolean;
  exposeUnauthedRoute?: string;
  forceSiemTamper?: boolean;
  customFindings?: Array<{
    checkId?: string;
    category?: SelfScanCategory;
    severity: SelfScanSeverity;
    title: string;
    evidence: string;
    remediation: string;
  }>;
};

export type SelfScanStatus = {
  enabled: boolean;
  intervalMs: number;
  lastScan: SelfScanReport | null;
  history: SelfScanReport[];
  openFindingsCount: number;
};

export const MAX_SCAN_HISTORY = 30;
const TOTAL_CHECKS = 7;
const MIN_RUNTIME_SCAN_MS = 5_000;
const MIN_TEST_SCAN_MS = 50;
const MAX_SCAN_INTERVAL_MS = 3_600_000;
const SELF_SCAN_PRESETS_MS = [5_000, 10_000, 15_000, 30_000, 60_000, 120_000, 300_000, 600_000, 1_800_000, 3_600_000] as const;

export function resolveSelfScanPresetMs(requestedMs: number): number {
  let best: number = 60_000;
  let bestDiff = Infinity;
  for (const preset of SELF_SCAN_PRESETS_MS) {
    const diff = Math.abs(preset - requestedMs);
    if (diff < bestDiff) {
      bestDiff = diff;
      best = preset;
    }
  }
  return best;
}

// Explicit allowlist of the 19 intentionally public /v1/* endpoints.
const PUBLIC_V1_ALLOWLIST = new Set<string>([
  'GET /v1/modules',
  'GET /v1/capabilities',
  'GET /v1/graph/demo',
  'GET /v1/radar/demo',
  'GET /v1/ml/model-info',
  'GET /v1/reports-store/status',
  'GET /v1/defense/summary',
  'GET /v1/defense/challenge',
  'POST /v1/defense/challenge/verify',
  'POST /v1/auth/signup',
  'POST /v1/auth/login',
  'POST /v1/auth/verify-2fa',
  'POST /v1/auth/refresh',
  'GET /v1/auth/oauth/status',
  'POST /v1/auth/oauth/google/token',
  'GET /v1/auth/oauth/:provider/start',
  'GET /v1/auth/oauth/:provider/callback',
  'GET /v1/auth/sso/saml',
  'POST /v1/auth/sso/callback',
  'POST /v1/auth/accept-invite',
]);

const KNOWN_WEAK_SECRETS = new Set([
  'dev-secret-change-me',
  'dev-refresh-secret-change-me',
  'changeme',
  'secret',
  'password',
  'default',
]);

type ProbeCallback = () => SelfScanFinding[] | Promise<SelfScanFinding[]>;

let appRef: Express | null = null;
let probeOverrides: SelfScanProbeOverrides | null = null;
const registeredProbes = new Map<string, ProbeCallback>();
const scanHistory: SelfScanReport[] = [];

function clampScanInterval(raw: number): number {
  const floor = process.env.NODE_ENV === 'test' ? MIN_TEST_SCAN_MS : MIN_RUNTIME_SCAN_MS;
  if (!Number.isFinite(raw) || raw <= 0) return 60_000;
  return Math.min(MAX_SCAN_INTERVAL_MS, Math.max(floor, Math.trunc(raw)));
}

let scannerEnabled = true;
let scanIntervalMs = clampScanInterval(Number(process.env.SELF_SCAN_INTERVAL_MS ?? 60_000));
let scanTimer: NodeJS.Timeout | null = null;
let scanInFlight = false;
let previousStatus: SelfScanReport['status'] | null = null;

export function setSelfScannerApp(app: Express | null): void {
  appRef = app;
}

export function registerSelfScanProbe(id: string, fn: ProbeCallback): () => void {
  registeredProbes.set(id, fn);
  return () => {
    registeredProbes.delete(id);
  };
}

export function setSelfScanProbeOverrides(overrides: SelfScanProbeOverrides | null): void {
  probeOverrides = overrides;
}

export function redactSecrets(input: string): string {
  return input
    .replace(/Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi, 'Bearer [REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, '[REDACTED_JWT]')
    .replace(/\b[0-9a-f]{32,}\b/gi, '[REDACTED_HEX]')
    .replace(/((?:JWT_SECRET|JWT_REFRESH_SECRET|FIRMWARE_ENC_KEY|SIEM_CHAIN_SECRET|NVD_API_KEY)\s*[=:]\s*)([^\s,;]+)/gi, '$1[REDACTED]');
}

type ExpressLayer = {
  name?: string;
  rawPath?: unknown;
  path?: string;
  regexp?: RegExp;
  handle?: ((...args: unknown[]) => unknown) & {
    stack?: ExpressLayer[];
    resetKey?: unknown;
  };
  route?: {
    path?: unknown;
    methods?: Record<string, boolean>;
    stack?: Array<{ name?: string; handle?: unknown }>;
  };
};

function joinRoutePaths(prefix: string, segment: string): string {
  const cleanPrefix = prefix === '/' ? '' : prefix.replace(/\/+$/, '');
  const cleanSeg = segment === '/' ? '' : segment.startsWith('/') ? segment : `/${segment}`;
  const combined = `${cleanPrefix}${cleanSeg}`;
  return combined === '' ? '/' : combined;
}

function extractLayerPaths(layer: ExpressLayer): string[] {
  const raw = layer.rawPath ?? layer.path;
  if (typeof raw === 'string') return [raw];
  if (Array.isArray(raw)) {
    return raw.filter((item): item is string => typeof item === 'string');
  }
  if (layer.regexp instanceof RegExp) {
    const src = layer.regexp.source
      .replace(/^\^/, '')
      .replace(/\\\/\?\(\?=\\\/\|\$\)$/, '')
      .replace(/\\\//g, '/')
      .replace(/\$$/, '');
    if (src.startsWith('/')) return [src];
  }
  return [''];
}

function isAuthMiddleware(handle: unknown, name?: string): boolean {
  return handle === requireAuth || name === 'requireAuth' || (typeof handle === 'function' && handle.name === 'requireAuth');
}

function isRateLimitMiddleware(layer: ExpressLayer): boolean {
  if (typeof layer.handle?.resetKey === 'function') return true;
  const n = (layer.name ?? layer.handle?.name ?? '').toLowerCase();
  return n.includes('ratelimit');
}

type DiscoveredRoute = {
  method: string;
  path: string;
  authenticated: boolean;
};

function getAppRouterStack(app: Express): ExpressLayer[] | null {
  const anyApp = app as unknown as {
    router?: { stack?: ExpressLayer[] };
    _router?: { stack?: ExpressLayer[] };
  };
  return anyApp.router?.stack ?? anyApp._router?.stack ?? null;
}

function walkRouterStack(
  stack: ExpressLayer[],
  prefix: string,
  inheritedAuth: boolean,
  routes: DiscoveredRoute[],
  stats: { rateLimiters: number }
): void {
  let routerAuthActive = inheritedAuth;

  for (const layer of stack) {
    if (isRateLimitMiddleware(layer)) {
      stats.rateLimiters += 1;
    }

    if (layer.route) {
      const routePaths = Array.isArray(layer.route.path)
        ? layer.route.path.filter((p): p is string => typeof p === 'string')
        : typeof layer.route.path === 'string'
          ? [layer.route.path]
          : ['/'];
      const methods = Object.entries(layer.route.methods ?? {})
        .filter(([, enabled]) => enabled)
        .map(([m]) => m.toUpperCase())
        .filter((m) => m !== 'HEAD' && m !== 'OPTIONS');
      const hasRouteAuth =
        routerAuthActive ||
        (layer.route.stack ?? []).some((sub) => isAuthMiddleware(sub.handle, sub.name));

      for (const rp of routePaths) {
        const fullPath = joinRoutePaths(prefix, rp);
        for (const method of methods) {
          routes.push({
            method: method === '_ALL' ? 'ALL' : method,
            path: fullPath,
            authenticated: hasRouteAuth,
          });
        }
      }
      continue;
    }

    // Router-level auth middleware mounted across subsequent layers (e.g., router.use(requireAuth))
    if (!layer.handle?.stack && isAuthMiddleware(layer.handle, layer.name)) {
      const layerPaths = extractLayerPaths(layer);
      if (layerPaths.includes('/') || layerPaths.includes('')) {
        routerAuthActive = true;
      }
      continue;
    }

    if (layer.handle && Array.isArray(layer.handle.stack)) {
      const prefixes = extractLayerPaths(layer);
      for (const p of prefixes) {
        const nextPrefix = joinRoutePaths(prefix, p);
        walkRouterStack(layer.handle.stack, nextPrefix, routerAuthActive, routes, stats);
      }
    }
  }
}

function severityPenalty(severity: SelfScanSeverity): number {
  switch (severity) {
    case 'critical':
      return 30;
    case 'high':
      return 18;
    case 'medium':
      return 10;
    case 'low':
      return 4;
    case 'info':
      return 0;
  }
}

function makeFinding(
  nowIso: string,
  spec: Omit<SelfScanFinding, 'id' | 'status' | 'detectedAt'>
): SelfScanFinding {
  return {
    id: `sf_${randomUUID().slice(0, 8)}`,
    checkId: spec.checkId,
    category: spec.category,
    severity: spec.severity,
    title: redactSecrets(spec.title),
    evidence: redactSecrets(spec.evidence),
    remediation: spec.remediation,
    status: 'open',
    detectedAt: nowIso,
  };
}

export async function runSelfScan(
  opts: { trigger?: 'scheduled' | 'manual' | 'copilot' | 'startup' } = {}
): Promise<SelfScanReport> {
  const trigger = opts.trigger ?? 'manual';
  const startedAt = new Date().toISOString();
  const t0 = performance.now();
  const isProd = process.env.NODE_ENV === 'production';

  const findings: SelfScanFinding[] = [];
  let checksPassed = 0;

  // ── Check 1: headers-csp ──
  {
    const beforeCount = findings.length;
    const telemetry = getSecurityTelemetry();
    const cspControl = telemetry.controls.find((c) => c.id === 'csp-hsts');
    const xPoweredByDisabled = probeOverrides?.enableXPoweredBy
      ? false
      : appRef
        ? appRef.get('x-powered-by') === false
        : true;

    if (probeOverrides?.disableCsp || !cspControl?.active) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'headers-csp',
          category: 'headers-csp',
          severity: 'high',
          title: 'Strict Content-Security-Policy / HSTS header enforcement disabled',
          evidence: probeOverrides?.disableCsp
            ? 'CSP header guard disabled by active runtime configuration probe.'
            : 'Security telemetry reports csp-hsts control inactive.',
          remediation: "Restore strict Content-Security-Policy (default-src 'self'; object-src 'none'; frame-ancestors 'none') and helmet HSTS headers.",
        })
      );
    }

    if (!xPoweredByDisabled) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'headers-csp',
          category: 'headers-csp',
          severity: 'medium',
          title: 'Express X-Powered-By server fingerprint header is enabled',
          evidence: "app.get('x-powered-by') is not false.",
          remediation: "Call app.disable('x-powered-by') during Express initialization.",
        })
      );
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  // ── Check 2: auth-secrets ──
  {
    const beforeCount = findings.length;
    const jwtSecret = (process.env.JWT_SECRET ?? '').trim();
    const refreshSecret = (process.env.JWT_REFRESH_SECRET ?? '').trim();

    const jwtWeak =
      Boolean(probeOverrides?.weakSecret) ||
      !jwtSecret ||
      KNOWN_WEAK_SECRETS.has(jwtSecret.toLowerCase()) ||
      jwtSecret.length < 32;
    const refreshWeak =
      Boolean(probeOverrides?.weakSecret) ||
      !refreshSecret ||
      KNOWN_WEAK_SECRETS.has(refreshSecret.toLowerCase()) ||
      refreshSecret.length < 32;

    if (jwtWeak || refreshWeak) {
      const seededOrProd = Boolean(probeOverrides?.weakSecret) || isProd;
      findings.push(
        makeFinding(startedAt, {
          checkId: 'auth-secrets',
          category: 'auth-secrets',
          severity: seededOrProd ? 'critical' : 'info',
          title: seededOrProd
            ? 'Weak or default JWT signing secret configured'
            : 'Development JWT secret advisory (non-production)',
          evidence: probeOverrides?.weakSecret
            ? 'Seeded weak JWT secret detected: JWT_SECRET=[REDACTED] fails >=32-byte entropy check.'
            : `JWT_SECRET configured=${Boolean(jwtSecret)} (len=${jwtSecret.length}), JWT_REFRESH_SECRET configured=${Boolean(refreshSecret)} (len=${refreshSecret.length}) [REDACTED].`,
          remediation: 'Provision high-entropy >=32-byte random values for JWT_SECRET and JWT_REFRESH_SECRET via environment secrets.',
        })
      );
    }

    const encConfigured = !probeOverrides?.missingEncKey && firmwareEncryptionConfigured();
    if (!encConfigured) {
      const seededOrProd = Boolean(probeOverrides?.missingEncKey) || isProd;
      findings.push(
        makeFinding(startedAt, {
          checkId: 'auth-secrets',
          category: 'auth-secrets',
          severity: seededOrProd ? 'high' : 'info',
          title: seededOrProd
            ? 'Firmware-at-rest AES-256-GCM encryption key missing'
            : 'Firmware-at-rest encryption key advisory (non-production)',
          evidence: 'FIRMWARE_ENC_KEY is missing or invalid (expected 32-byte hex/base64 key [REDACTED]).',
          remediation: 'Set FIRMWARE_ENC_KEY to a 64-hex-character (256-bit) key so uploaded firmware blobs are sealed at rest.',
        })
      );
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  // ── Check 3: cors-origin ──
  {
    const beforeCount = findings.length;
    const rawOrigins = probeOverrides?.allowedOriginsOverride ?? process.env.ALLOWED_ORIGINS ?? '';
    const origins = rawOrigins
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    if (probeOverrides?.wildcardCors || origins.includes('*')) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'cors-origin',
          category: 'cors-origin',
          severity: isProd || probeOverrides?.wildcardCors ? 'critical' : 'high',
          title: 'Wildcard (*) CORS origin allowed with credentialed API',
          evidence: `ALLOWED_ORIGINS contains wildcard '*' (${probeOverrides?.wildcardCors ? 'runtime probe' : 'environment config'}).`,
          remediation: 'Restrict ALLOWED_ORIGINS to explicit trusted HTTPS origins; never allow * alongside credentials.',
        })
      );
    } else if (isProd && origins.some((o) => o.startsWith('http://'))) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'cors-origin',
          category: 'cors-origin',
          severity: 'high',
          title: 'Insecure plain-HTTP CORS origin permitted in production',
          evidence: `Non-HTTPS origin present in ALLOWED_ORIGINS (${origins.filter((o) => o.startsWith('http://')).length} entry/entries).`,
          remediation: 'Use HTTPS origins exclusively in production ALLOWED_ORIGINS.',
        })
      );
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  // Walk Express 5 stack once for both Check 4 (rate-limit) and Check 5 (route-rbac)
  const discoveredRoutes: DiscoveredRoute[] = [];
  const stackStats = { rateLimiters: 0 };
  if (appRef) {
    const rootStack = getAppRouterStack(appRef);
    if (rootStack) {
      walkRouterStack(rootStack, '', false, discoveredRoutes, stackStats);
    }
  }

  // ── Check 4: rate-limit ──
  {
    const beforeCount = findings.length;
    if (probeOverrides?.disableRateLimit || (appRef && stackStats.rateLimiters === 0)) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'rate-limit',
          category: 'rate-limit',
          severity: 'high',
          title: 'API rate-limiting middleware is missing or disabled',
          evidence: probeOverrides?.disableRateLimit
            ? 'Rate-limiter middleware bypassed by active runtime probe.'
            : `Detected ${stackStats.rateLimiters} express-rate-limit middleware layer(s) on Express router stack.`,
          remediation: 'Mount express-rate-limit global, auth, copilot, and mutation limiters in app.ts.',
        })
      );
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  // ── Check 5: route-rbac ──
  {
    const beforeCount = findings.length;
    const v1Routes = discoveredRoutes.filter((r) => r.path.startsWith('/v1/'));
    const unauthedUnexpected = v1Routes.filter((r) => {
      if (r.authenticated) return false;
      const sig = `${r.method} ${r.path}`;
      return !PUBLIC_V1_ALLOWLIST.has(sig);
    });

    for (const bad of unauthedUnexpected) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'route-rbac',
          category: 'route-rbac',
          severity: 'critical',
          title: `Unprotected API endpoint missing requireAuth: ${bad.method} ${bad.path}`,
          evidence: `Express 5 stack traversal found ${bad.method} ${bad.path} without requireAuth and outside the 19-route public allowlist.`,
          remediation: `Attach requireAuth (and requirePerm(...) for privileged mutations) to ${bad.method} ${bad.path}.`,
        })
      );
    }

    if (probeOverrides?.exposeUnauthedRoute) {
      const sig = probeOverrides.exposeUnauthedRoute.trim();
      findings.push(
        makeFinding(startedAt, {
          checkId: 'route-rbac',
          category: 'route-rbac',
          severity: 'critical',
          title: `Unprotected API endpoint detected: ${sig}`,
          evidence: `Seeded route-RBAC probe detected unauthenticated route ${sig} outside public allowlist.`,
          remediation: `Attach requireAuth and RBAC permission middleware to ${sig}, or remove the debug route.`,
        })
      );
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  // ── Check 6: siem-integrity & runtime health ──
  {
    const beforeCount = findings.length;
    const chain = await verifyAuditChainAsync();
    const memChain = verifyAuditChain();
    if (probeOverrides?.forceSiemTamper || !chain.intact || !memChain.intact) {
      const onlyHistoricalDevDbMismatch =
        !isProd && !probeOverrides?.forceSiemTamper && memChain.intact && !chain.intact;
      findings.push(
        makeFinding(startedAt, {
          checkId: 'siem-integrity',
          category: 'siem-integrity',
          severity: onlyHistoricalDevDbMismatch ? 'info' : 'critical',
          title: onlyHistoricalDevDbMismatch
            ? 'Historical PostgreSQL SIEM chain advisory (non-production)'
            : 'SIEM cryptographic audit hash-chain integrity failure',
          evidence: probeOverrides?.forceSiemTamper
            ? 'Simulated SIEM hash-chain tampering detected during integrity verification.'
            : onlyHistoricalDevDbMismatch
              ? `Persistent dev siem_events mismatch at seq ${chain.brokenAtSeq ?? 'unknown'}; live in-process SIEM chain intact (${memChain.checked} entries).`
              : `Audit hash chain broken at sequence ${(!memChain.intact ? memChain.brokenAtSeq : chain.brokenAtSeq) ?? 'unknown'} (checked ${chain.checked} entries).`,
          remediation: 'Inspect siem_events / auth_audit logs for tampering and rotate SIEM_CHAIN_SECRET.',
        })
      );
    }

    try {
      await dbHealth();
    } catch (err) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'siem-integrity',
          category: 'runtime-health',
          severity: 'high',
          title: 'Persistence health check failed during self-scan',
          evidence: (err as Error).message || 'Database readiness probe threw an error.',
          remediation: 'Verify DATABASE_URL connectivity and PostgreSQL pool health.',
        })
      );
    }

    const mem = process.memoryUsage();
    const heapUsedMb = Math.round((mem.heapUsed / 1024 / 1024) * 10) / 10;
    if (heapUsedMb > 1536) {
      findings.push(
        makeFinding(startedAt, {
          checkId: 'siem-integrity',
          category: 'runtime-health',
          severity: 'medium',
          title: `Elevated Node.js heap utilization (${heapUsedMb} MB)`,
          evidence: `process.memoryUsage().heapUsed=${heapUsedMb} MB exceeds 1536 MB threshold (pool=${getPoolInfo().mode}).`,
          remediation: 'Inspect bounded caches and worker pool memory allocation.',
        })
      );
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  // ── Check 7: seeded-vuln-probe ──
  {
    const beforeCount = findings.length;

    for (const [, probeFn] of registeredProbes.entries()) {
      try {
        const res = await probeFn();
        for (const f of res) {
          findings.push({
            ...f,
            id: f.id || `sf_${randomUUID().slice(0, 8)}`,
            title: redactSecrets(f.title),
            evidence: redactSecrets(f.evidence),
            status: 'open',
            detectedAt: f.detectedAt || startedAt,
          });
        }
      } catch (err) {
        findings.push(
          makeFinding(startedAt, {
            checkId: 'seeded-vuln-probe',
            category: 'seeded-vuln-probe',
            severity: 'medium',
            title: 'Registered self-scan probe threw an execution error',
            evidence: redactSecrets((err as Error).message || 'probe failure'),
            remediation: 'Check custom self-scan probe implementation.',
          })
        );
      }
    }

    if (probeOverrides?.customFindings?.length) {
      for (const cf of probeOverrides.customFindings) {
        findings.push(
          makeFinding(startedAt, {
            checkId: cf.checkId ?? 'seeded-vuln-probe',
            category: cf.category ?? 'seeded-vuln-probe',
            severity: cf.severity,
            title: cf.title,
            evidence: cf.evidence,
            remediation: cf.remediation,
          })
        );
      }
    }

    const added = findings.slice(beforeCount);
    if (added.every((f) => f.severity === 'info')) checksPassed += 1;
  }

  const totalPenalty = findings.reduce((acc, f) => acc + severityPenalty(f.severity), 0);
  const score = Math.max(0, Math.min(100, 100 - totalPenalty));

  const hasCritOrHigh = findings.some((f) => f.severity === 'critical' || f.severity === 'high');
  const hasMedOrLow = findings.some((f) => f.severity === 'medium' || f.severity === 'low');
  const status: SelfScanReport['status'] =
    hasCritOrHigh || score < 70 ? 'vulnerable' : hasMedOrLow || score < 100 ? 'warnings' : 'secure';

  const finishedAt = new Date().toISOString();
  const durationMs = Math.max(0.01, Math.round((performance.now() - t0) * 100) / 100);
  const v1RouteCount = discoveredRoutes.filter((r) => r.path.startsWith('/v1/')).length;

  const report: SelfScanReport = {
    scanId: `scan_${randomUUID().slice(0, 8)}`,
    trigger,
    startedAt,
    finishedAt,
    durationMs,
    score,
    status,
    checksRun: TOTAL_CHECKS,
    checksPassed,
    findings,
    processSummary: `Executed ${TOTAL_CHECKS} self-audit checks (${checksPassed}/${TOTAL_CHECKS} passed) across ${v1RouteCount} discovered /v1/* routes, security headers, secrets hygiene, CORS, rate limiters, SIEM hash-chain, and runtime probes in ${durationMs}ms.`,
  };

  scanHistory.unshift(report);
  if (scanHistory.length > MAX_SCAN_HISTORY) {
    scanHistory.length = MAX_SCAN_HISTORY;
  }

  if (status === 'vulnerable') {
    await audit('self_scan_vulnerability_detected', {}).catch(() => undefined);
  } else if (previousStatus === 'vulnerable' && status === 'secure') {
    await audit('self_scan_remediated', {}).catch(() => undefined);
  }
  previousStatus = status;

  return report;
}

export function getSelfScanStatus(): SelfScanStatus {
  const lastScan = scanHistory[0] ?? null;
  const openFindingsCount = lastScan
    ? lastScan.findings.filter((f) => f.status === 'open' && f.severity !== 'info').length
    : 0;
  return {
    enabled: scannerEnabled,
    intervalMs: scanIntervalMs,
    lastScan,
    history: [...scanHistory],
    openFindingsCount,
  };
}

function scheduleTimer(): void {
  if (scanTimer) {
    clearInterval(scanTimer);
    scanTimer = null;
  }
  if (!scannerEnabled) return;
  const safeMs = clampScanInterval(scanIntervalMs);
  scanTimer = setInterval(() => {
    if (!scannerEnabled || scanInFlight) return;
    scanInFlight = true;
    void runSelfScan({ trigger: 'scheduled' }).finally(() => {
      scanInFlight = false;
    });
  }, safeMs);
  scanTimer.unref();
}

export function startSelfScannerLoop(intervalMs?: number): void {
  if (intervalMs !== undefined && Number.isFinite(intervalMs) && intervalMs > 0) {
    scanIntervalMs = clampScanInterval(intervalMs);
  }
  scannerEnabled = true;
  scheduleTimer();
}

export function pauseSelfScanner(): void {
  scannerEnabled = false;
  if (scanTimer) {
    clearInterval(scanTimer);
    scanTimer = null;
  }
}

export function resumeSelfScanner(intervalMs?: number): void {
  if (intervalMs !== undefined && Number.isFinite(intervalMs) && intervalMs > 0) {
    scanIntervalMs = clampScanInterval(intervalMs);
  }
  scannerEnabled = true;
  scheduleTimer();
}

export function stopSelfScannerLoop(): void {
  scannerEnabled = false;
  if (scanTimer) {
    clearInterval(scanTimer);
    scanTimer = null;
  }
}
