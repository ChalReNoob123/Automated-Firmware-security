import { NextRequest, NextResponse } from 'next/server';
import crypto from 'node:crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const MUTATING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const ALLOWED_PATH_RE = /^\/(?:v1\/[a-zA-Z0-9._~!$&'()*+,;=:@\/-]+|health|ready)$/;
const TRAVERSAL_OR_PROBE_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e|%00|\\|<script\b|169\.254\.169\.254|@/i;
const PROXY_RATE_WINDOW_MS = 60_000;
const PROXY_RATE_MAX = process.env.NODE_ENV === 'production' ? 120 : 300;
const proxyRateBuckets = new Map<string, { count: number; resetAt: number }>();

const STRIP_REQ_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'trailer',
  'upgrade',
  'content-length',
  'forwarded',
  'proxy-authorization',
  'proxy-connection',
  'x-forwarded-host',
  'x-forwarded-server',
  'x-forwarded-port',
  'x-original-url',
  'x-rewrite-url',
  'x-override-url',
  'x-real-ip',
  'true-client-ip',
  'cf-connecting-ip',
]);
const STRIP_RES_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-encoding',
  'content-length',
  'x-powered-by',
  'server',
]);

function checkProxyRateLimit(ip: string): { allowed: boolean; remaining: number; retryAfter: number } {
  const now = Date.now();
  if (proxyRateBuckets.size > 2048) {
    for (const [k, v] of proxyRateBuckets) {
      if (v.resetAt <= now) proxyRateBuckets.delete(k);
    }
    if (proxyRateBuckets.size > 2048) {
      // Evict oldest entries instead of clearing all active rate-limit state.
      for (const k of proxyRateBuckets.keys()) {
        proxyRateBuckets.delete(k);
        if (proxyRateBuckets.size <= 1024) break;
      }
    }
  }
  const existing = proxyRateBuckets.get(ip);
  if (!existing || existing.resetAt <= now) {
    proxyRateBuckets.set(ip, { count: 1, resetAt: now + PROXY_RATE_WINDOW_MS });
    return { allowed: true, remaining: PROXY_RATE_MAX - 1, retryAfter: Math.ceil(PROXY_RATE_WINDOW_MS / 1000) };
  }
  existing.count += 1;
  const remaining = Math.max(0, PROXY_RATE_MAX - existing.count);
  const retryAfter = Math.max(1, Math.ceil((existing.resetAt - now) / 1000));
  return { allowed: existing.count <= PROXY_RATE_MAX, remaining, retryAfter };
}

function resolveUpstream(): string {
  const raw =
    process.env.INTERNAL_API_URL ||
    process.env.NEXT_PUBLIC_API_URL ||
    (process.env.NODE_ENV === 'production' ? 'https://sentinelforge-api.vercel.app' : 'http://127.0.0.1:4001');
  return raw.replace(/\/+$/, '');
}

async function handleProxy(req: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const method = req.method.toUpperCase();
  if (!ALLOWED_METHODS.has(method)) {
    return NextResponse.json({ error: 'Method not allowed by reverse proxy' }, { status: 405 });
  }

  // Reject conflicting smuggling headers at the reverse-proxy boundary
  if (req.headers.has('content-length') && req.headers.has('transfer-encoding')) {
    return NextResponse.json({ error: 'Malformed smuggling headers rejected' }, { status: 400 });
  }

  // Enforce same-origin boundary for mutating browser requests proxied here
  if (MUTATING_METHODS.has(method)) {
    const secFetchSite = String(req.headers.get('sec-fetch-site') ?? '').toLowerCase();
    const origin = (req.headers.get('origin') ?? '').trim();
    if (secFetchSite === 'cross-site') {
      return NextResponse.json({ error: 'Cross-site mutation denied at reverse proxy' }, { status: 403 });
    }
    if (origin && origin !== req.nextUrl.origin) {
      return NextResponse.json({ error: 'Cross-origin request rejected at reverse proxy' }, { status: 403 });
    }
  }

  const clientIp =
    (req.headers.get('cf-connecting-ip') ?? req.headers.get('x-real-ip') ?? req.headers.get('x-forwarded-for') ?? 'local')
      .split(',')[0]
      .trim() || 'local';
  const rate = checkProxyRateLimit(clientIp);
  if (!rate.allowed) {
    return NextResponse.json(
      { error: 'Reverse proxy rate limit exceeded — slow down.' },
      { status: 429, headers: { 'Retry-After': String(rate.retryAfter), 'X-RateLimit-Remaining': '0' } },
    );
  }

  const { path } = await context.params;
  const normalized = '/' + (path ?? []).join('/');
  const rawUrl = `${normalized}${req.nextUrl.search}`;

  if (rawUrl.length > 4096 || !ALLOWED_PATH_RE.test(normalized) || TRAVERSAL_OR_PROBE_RE.test(rawUrl)) {
    return NextResponse.json({ error: 'Reverse proxy blocked forbidden or malformed target path' }, { status: 400 });
  }

  const upstreamBase = resolveUpstream();
  // Prevent proxy self-looping back onto /api/proxy and pin exact URL origin + protocol
  if (upstreamBase.includes('/api/proxy')) {
    return NextResponse.json({ error: 'Misconfigured upstream API target' }, { status: 500 });
  }

  let parsedUpstream: URL;
  let parsedTarget: URL;
  try {
    parsedUpstream = new URL(upstreamBase);
    parsedTarget = new URL(rawUrl, parsedUpstream);
  } catch {
    return NextResponse.json({ error: 'Malformed upstream reverse proxy URL' }, { status: 400 });
  }
  if (
    (parsedUpstream.protocol !== 'http:' && parsedUpstream.protocol !== 'https:') ||
    parsedTarget.origin !== parsedUpstream.origin ||
    parsedTarget.pathname !== normalized
  ) {
    return NextResponse.json({ error: 'Reverse proxy pinned origin verification failed' }, { status: 403 });
  }

  const targetUrl = parsedTarget.toString();
  const reqIdHeader = req.headers.get('x-request-id');
  const reqId = reqIdHeader && /^[a-zA-Z0-9_-]{1,64}$/.test(reqIdHeader) ? reqIdHeader : crypto.randomUUID().slice(0, 12);

  // Strip both static and Connection-nominated hop-by-hop headers (RFC 9110)
  const dynamicHopByHop = new Set(
    String(req.headers.get('connection') ?? '')
      .split(',')
      .map((h) => h.trim().toLowerCase())
      .filter(Boolean),
  );

  const forwardHeaders = new Headers();
  req.headers.forEach((value, key) => {
    const lk = key.toLowerCase();
    if (!STRIP_REQ_HEADERS.has(lk) && !dynamicHopByHop.has(lk)) {
      forwardHeaders.set(key, value);
    }
  });
  forwardHeaders.set('x-sf-proxy', 'next-reverse-proxy');
  forwardHeaders.set('x-sf-proxy-hop', 'verified-same-origin');
  forwardHeaders.set('x-request-id', reqId);
  if (!forwardHeaders.has('origin')) {
    forwardHeaders.set('origin', req.nextUrl.origin);
  }

  let body: ArrayBuffer | undefined;
  if (method !== 'GET' && method !== 'HEAD') {
    const contentLen = Number(req.headers.get('content-length') ?? '0');
    if (Number.isFinite(contentLen) && contentLen > 16 * 1024 * 1024) {
      return NextResponse.json({ error: 'Payload exceeds 16 MB proxy guard limit' }, { status: 413 });
    }
    body = await req.arrayBuffer();
    if (body.byteLength > 16 * 1024 * 1024) {
      return NextResponse.json({ error: 'Payload exceeds 16 MB proxy guard limit' }, { status: 413 });
    }
  }

  const ctrl = new AbortController();
  const timeout = setTimeout(() => ctrl.abort(), 25_000);
  try {
    const upstreamRes = await fetch(targetUrl, {
      method,
      headers: forwardHeaders,
      body: body && body.byteLength > 0 ? body : undefined,
      redirect: 'manual',
      signal: ctrl.signal,
    });

    const outHeaders = new Headers();
    upstreamRes.headers.forEach((val, key) => {
      const lk = key.toLowerCase();
      if (lk === 'set-cookie' || STRIP_RES_HEADERS.has(lk)) return;
      outHeaders.set(key, val);
    });

    // Preserve multiple Set-Cookie headers cleanly on same-origin responses
    const getSetCookie = (upstreamRes.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
    const cookies = typeof getSetCookie === 'function' ? getSetCookie.call(upstreamRes.headers) : [];
    if (cookies.length > 0) {
      for (const c of cookies) outHeaders.append('set-cookie', c);
    } else {
      const singleCookie = upstreamRes.headers.get('set-cookie');
      if (singleCookie) outHeaders.append('set-cookie', singleCookie);
    }

    outHeaders.set('x-request-id', reqId);
    outHeaders.set('x-sf-proxied', '1');
    outHeaders.set('x-sf-proxy-hop', 'verified-same-origin');
    outHeaders.set('x-ratelimit-remaining', String(rate.remaining));
    outHeaders.set('x-content-type-options', 'nosniff');
    outHeaders.set('x-frame-options', 'DENY');
    outHeaders.set('referrer-policy', 'strict-origin-when-cross-origin');
    outHeaders.set('cross-origin-resource-policy', 'same-origin');
    outHeaders.set('x-dns-prefetch-control', 'off');
    outHeaders.set('cache-control', 'no-store');

    const upstreamLen = Number(upstreamRes.headers.get('content-length') ?? '0');
    if (Number.isFinite(upstreamLen) && upstreamLen > 32 * 1024 * 1024) {
      return NextResponse.json({ error: 'Upstream response exceeds 32 MB proxy guard limit' }, { status: 502 });
    }
    const payload = method === 'HEAD' ? null : await upstreamRes.arrayBuffer();
    if (payload && payload.byteLength > 32 * 1024 * 1024) {
      return NextResponse.json({ error: 'Upstream response exceeds 32 MB proxy guard limit' }, { status: 502 });
    }
    return new NextResponse(payload, {
      status: upstreamRes.status,
      statusText: upstreamRes.statusText,
      headers: outHeaders,
    });
  } catch {
    return NextResponse.json({ error: 'Upstream SentinelForge API unreachable via reverse proxy' }, { status: 502 });
  } finally {
    clearTimeout(timeout);
  }
}

export async function GET(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
export async function POST(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
export async function PUT(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
export async function PATCH(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
export async function DELETE(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
export async function HEAD(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
export async function OPTIONS(req: NextRequest, ctx: { params: Promise<{ path: string[] }> }) {
  return handleProxy(req, ctx);
}
