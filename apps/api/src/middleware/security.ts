import type { NextFunction, Request, Response } from 'express';
import { audit } from '../db.js';
import { firmwareEncryptionConfigured } from '../firmwareCrypto.js';

// URL-level traversal, smuggling, and query injection signatures (scoped to URL/query,
// never inspecting JSON request bodies where firmware analysis strings legitimately live).
const TRAVERSAL_RE = /(?:^|[\\/=])\.\.(?:[\\/]|$)|%2e%2e|%00|\\x00/i;
const QUERY_PROBE_RE = /(?:<script\b|union\s+select\b|<!entity\b|169\.254\.169\.254)/i;
const BAD_HOST_HEADER_RE = /[\s@\r\n,\\/]/;
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH']);

let blockedProbes = 0;

export function getSecurityTelemetry() {
  return {
    tier: 'Advanced+' as const,
    blockedProbes,
    controls: [
      { id: 'smuggling-guard', label: 'HTTP Smuggling & Path Traversal Guard', active: true },
      { id: 'reverse-proxy-shield', label: 'Same-Origin Reverse Proxy Boundary', active: true },
      { id: 'header-override-guard', label: 'URL Override & Proxy Spoof Blocker', active: true },
      { id: 'mime-enforcer', label: 'Strict Mutation Content-Type Enforcement', active: true },
      { id: 'origin-guard', label: 'Cross-Site Cookie Origin Validation', active: true },
      { id: 'cookie-sealing', label: 'AES-256-GCM Sealed Refresh Cookies', active: true },
      { id: 'siem-chain', label: 'Keyed JWS HS256 Audit Hash Chain', active: true },
      { id: 'firmware-at-rest', label: 'AES-256-GCM Firmware Blob Encryption', active: firmwareEncryptionConfigured() },
      { id: 'proto-guard', label: 'Prototype-Pollution & Depth Limiter', active: true },
      { id: 'host-header-shield', label: 'Host & Forwarded-Host Injection Shield', active: true },
      { id: 'tenant-attestation-isolation', label: 'Strict Org-Scoped Attestation Gate', active: true },
      { id: 'csp-hsts', label: 'Strict CSP + HSTS + Permissions-Policy', active: true },
    ],
  };
}

/** Reject HTTP request smuggling, header-override spoofing, path traversal, and dangerous query probes at the edge. */
export function pathAndHeaderGuard(req: Request, res: Response, next: NextFunction) {
  const hasCL = req.headers['content-length'] !== undefined;
  const hasTE = req.headers['transfer-encoding'] !== undefined;
  if (hasCL && hasTE) {
    blockedProbes += 1;
    void audit('security_smuggling_blocked', { ip: req.ip });
    return res.status(400).json({ error: 'Conflicting Content-Length and Transfer-Encoding headers rejected' });
  }

  if (
    req.headers['x-original-url'] !== undefined ||
    req.headers['x-rewrite-url'] !== undefined ||
    req.headers['x-override-url'] !== undefined
  ) {
    blockedProbes += 1;
    void audit('security_header_override_blocked', { ip: req.ip });
    return res.status(400).json({ error: 'Forbidden routing override header rejected' });
  }

  const hostHdr = String(req.headers.host ?? '');
  const fwdHostHdr = String(req.headers['x-forwarded-host'] ?? '');
  if ((hostHdr && BAD_HOST_HEADER_RE.test(hostHdr)) || (fwdHostHdr && BAD_HOST_HEADER_RE.test(fwdHostHdr))) {
    blockedProbes += 1;
    void audit('security_host_injection_blocked', { ip: req.ip });
    return res.status(400).json({ error: 'Malformed Host header rejected' });
  }

  if (req.method === 'TRACE' || req.method === 'TRACK' || req.method === 'CONNECT') {
    blockedProbes += 1;
    return res.status(405).json({ error: `HTTP ${req.method} disabled` });
  }

  const rawUrl = req.originalUrl || req.url || '';
  if (rawUrl.length > 4096) {
    blockedProbes += 1;
    return res.status(414).json({ error: 'URI Too Long' });
  }
  let decodedUrl = rawUrl;
  for (let pass = 0; pass < 2; pass++) {
    try {
      const next = decodeURIComponent(decodedUrl);
      if (next === decodedUrl) break;
      decodedUrl = next;
    } catch {
      blockedProbes += 1;
      void audit('waf_url_probe_blocked', { ip: req.ip });
      return res.status(400).json({ error: 'Malformed percent-encoding rejected' });
    }
  }
  if (
    TRAVERSAL_RE.test(rawUrl) ||
    QUERY_PROBE_RE.test(rawUrl) ||
    TRAVERSAL_RE.test(decodedUrl) ||
    QUERY_PROBE_RE.test(decodedUrl)
  ) {
    blockedProbes += 1;
    void audit('waf_url_probe_blocked', { ip: req.ip });
    return res.status(400).json({ error: 'Malformed or unsafe request URI rejected' });
  }

  res.setHeader('X-DNS-Prefetch-Control', 'off');
  res.setHeader('X-Download-Options', 'noopen');
  next();
}

/** Require application/json on non-empty state-changing requests (except raw binary firmware intake). */
export function enforceJsonContentType(req: Request, res: Response, next: NextFunction) {
  if (!MUTATION_METHODS.has(req.method)) return next();
  if (req.path.startsWith('/v1/firmware')) return next();

  const len = Number(req.headers['content-length'] ?? 0);
  if (!Number.isFinite(len) || len <= 0) return next();

  const ct = String(req.headers['content-type'] ?? '').toLowerCase();
  if (!ct.includes('application/json') && !ct.includes('+json')) {
    blockedProbes += 1;
    return res.status(415).json({ error: 'Unsupported Media Type — application/json required' });
  }
  next();
}

const VERCEL_PROJECT_ORIGIN_RE = /^https:\/\/sentinelforge(?:-[a-z0-9-]+)?-pranavborse61-7403s-projects\.vercel\.app$/i;

export function isTrustedOrigin(origin: string, allowSet: Set<string>): boolean {
  if (!origin) return false;
  if (allowSet.has(origin)) return true;
  if (origin === 'https://sentinelforge-bice.vercel.app') return true;
  return VERCEL_PROJECT_ORIGIN_RE.test(origin);
}

/** Block cross-site browser mutations targeting ambient cookie session routes. */
export function createOriginGuard(allowedOrigins: readonly string[]) {
  const allowSet = new Set(allowedOrigins);
  return (req: Request, res: Response, next: NextFunction) => {
    const secFetchSite = String(req.headers['sec-fetch-site'] ?? '').toLowerCase();
    const origin = typeof req.headers.origin === 'string' ? req.headers.origin.trim() : '';

    if (origin && !isTrustedOrigin(origin, allowSet)) {
      blockedProbes += 1;
      void audit('cross_site_origin_blocked', { ip: req.ip });
      return res.status(403).json({ error: 'Cross-site origin denied' });
    }
    if (secFetchSite === 'cross-site' && (!origin || !isTrustedOrigin(origin, allowSet))) {
      blockedProbes += 1;
      void audit('cross_site_fetch_blocked', { ip: req.ip });
      return res.status(403).json({ error: 'Cross-site cookie mutation denied' });
    }
    next();
  };
}
