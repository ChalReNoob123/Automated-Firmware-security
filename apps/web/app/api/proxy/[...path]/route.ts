import { NextRequest, NextResponse } from 'next/server';
import crypto from 'node:crypto';

export const runtime = 'nodejs';
export const dynamic = 'force-dynamic';

const ALLOWED_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);
const ALLOWED_PATH_RE = /^\/(?:v1\/[a-zA-Z0-9._~!$&'()*+,;=:@\/-]+|health|ready)$/;
const TRAVERSAL_OR_PROBE_RE = /(?:^|[\\/])\.\.(?:[\\/]|$)|%2e%2e|%00|\\|<script\b|169\.254\.169\.254|@/i;
const STRIP_REQ_HEADERS = new Set([
  'host',
  'connection',
  'keep-alive',
  'transfer-encoding',
  'te',
  'upgrade',
  'content-length',
  'x-forwarded-host',
  'x-original-url',
  'x-rewrite-url',
  'x-override-url',
]);
const STRIP_RES_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-encoding',
  'content-length',
  'x-powered-by',
]);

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

  const { path } = await context.params;
  const normalized = '/' + (path ?? []).join('/');
  const rawUrl = `${normalized}${req.nextUrl.search}`;

  if (!ALLOWED_PATH_RE.test(normalized) || TRAVERSAL_OR_PROBE_RE.test(rawUrl)) {
    return NextResponse.json({ error: 'Reverse proxy blocked forbidden or malformed target path' }, { status: 400 });
  }

  const upstreamBase = resolveUpstream();
  // Prevent proxy self-looping back onto /api/proxy
  if (upstreamBase.includes('/api/proxy')) {
    return NextResponse.json({ error: 'Misconfigured upstream API target' }, { status: 500 });
  }

  const targetUrl = `${upstreamBase}${rawUrl}`;
  const reqIdHeader = req.headers.get('x-request-id');
  const reqId = reqIdHeader && /^[a-zA-Z0-9_-]{1,64}$/.test(reqIdHeader) ? reqIdHeader : crypto.randomUUID().slice(0, 12);

  const forwardHeaders = new Headers();
  req.headers.forEach((value, key) => {
    const lk = key.toLowerCase();
    if (!STRIP_REQ_HEADERS.has(lk)) {
      forwardHeaders.set(key, value);
    }
  });
  forwardHeaders.set('x-sf-proxy', 'next-reverse-proxy');
  forwardHeaders.set('x-request-id', reqId);
  if (!forwardHeaders.has('origin')) {
    forwardHeaders.set('origin', req.nextUrl.origin);
  }

  let body: ArrayBuffer | undefined;
  if (method !== 'GET' && method !== 'HEAD') {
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
    outHeaders.set('x-content-type-options', 'nosniff');
    outHeaders.set('x-frame-options', 'DENY');
    outHeaders.set('referrer-policy', 'strict-origin-when-cross-origin');
    outHeaders.set('cache-control', 'no-store');

    const payload = method === 'HEAD' ? null : await upstreamRes.arrayBuffer();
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
