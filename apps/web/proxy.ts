import { NextRequest, NextResponse } from 'next/server';

const SMUGGLE_OR_TRAVERSAL_RE = /(?:^|[\\/=])\.\.(?:[\\/]|$)|%2e%2e|%00|\\|<script\b|169\.254\.169\.254/i;
const SENSITIVE_PROBE_RE = /(?:^|\/)\.(?:env|git|hg|svn|htaccess|htpasswd|aws|ssh)|(?:\.(?:sql|bak|swp|orig)|^\/(?:actuator|wp-admin|wp-login|phpinfo))(?:\?|\/|$)/i;
const BLOCKED_EDGE_METHODS = new Set(['TRACE', 'TRACK', 'CONNECT']);

export function proxy(req: NextRequest) {
  if (BLOCKED_EDGE_METHODS.has(req.method.toUpperCase())) {
    return NextResponse.json({ error: 'Unsafe HTTP method rejected at edge' }, { status: 405 });
  }
  if (req.headers.has('content-length') && req.headers.has('transfer-encoding')) {
    return NextResponse.json({ error: 'Malformed transfer framing rejected at edge' }, { status: 400 });
  }
  if (req.headers.has('x-original-url') || req.headers.has('x-rewrite-url') || req.headers.has('x-override-url')) {
    return NextResponse.json({ error: 'Header URL override rejected at edge' }, { status: 400 });
  }

  const raw = `${req.nextUrl.pathname}${req.nextUrl.search}`;
  if (raw.length > 4096) {
    return NextResponse.json({ error: 'Oversized URI rejected at edge' }, { status: 414 });
  }
  if (SMUGGLE_OR_TRAVERSAL_RE.test(raw) || SENSITIVE_PROBE_RE.test(req.nextUrl.pathname)) {
    return NextResponse.json({ error: 'Unsafe request path rejected at edge' }, { status: 400 });
  }

  const res = NextResponse.next();
  res.headers.set('X-Content-Type-Options', 'nosniff');
  res.headers.set('X-Frame-Options', 'DENY');
  res.headers.set('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.headers.set('X-XSS-Protection', '0');
  res.headers.set('X-Permitted-Cross-Domain-Policies', 'none');
  res.headers.set('X-DNS-Prefetch-Control', 'off');
  res.headers.set('Cross-Origin-Resource-Policy', 'same-origin');
  return res;
}

export const config = {
  matcher: ['/((?!_next/static|_next/image|favicon.ico|icon.svg).*)'],
};
