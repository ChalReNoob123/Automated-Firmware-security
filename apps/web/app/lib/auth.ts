'use client';
// Auth session: access token lives in MEMORY ONLY (never localStorage —
// XSS-readable storage is the quality gap this closes). The HttpOnly refresh
// cookie (same-site across localhost ports, Secure in prod) silently mints new
// access tokens on boot and on 401-retry. Attestation ids stay in localStorage:
// they authorize test scope, not identity, and must survive reloads for UX.
// One API base URL for the whole app — import { API_URL } everywhere instead of
// re-reading process.env in each component.
import { apiCache, dedupeInflight } from './cacheMemory';

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:4000';
const PROXY_BASE = '/api/proxy';
const API = typeof window !== 'undefined' ? PROXY_BASE : API_URL;

const NON_CACHEABLE_PREFIXES = [
  '/v1/auth/refresh',
  '/v1/auth/login',
  '/v1/auth/signup',
  '/v1/auth/logout',
  '/v1/auth/oauth',
  '/v1/auth/verify-2fa',
  '/v1/ops/ws',
];

function isCacheableGet(path: string, method: string, init: RequestInit): boolean {
  if (method !== 'GET' || init.cache === 'no-store' || init.signal) return false;
  if (path.includes('download') || path.includes('export') || path.includes('stream')) return false;
  return !NON_CACHEABLE_PREFIXES.some((prefix) => path.startsWith(prefix));
}

function resourceGroupPrefix(path: string): string {
  const parts = path.split('?')[0].split('/').filter(Boolean);
  if (parts.length >= 2) return `GET:/${parts[0]}/${parts[1]}`;
  return `GET:/${parts[0] ?? ''}`;
}

let access: string | null = null;
// Which refresh session this browser holds (from verify-2fa / refresh
// responses). Lets the Account Security Center mark the current device.
let sessionId: string | null = null;
let refreshInflight: Promise<string | null> | null = null;
let refreshFailedUntil = 0; // dedupes the browser's unavoidable 401 net-logs

async function fetchWithTimeout(input: string, init: RequestInit, timeoutMs: number): Promise<Response> {
  if (init.signal || typeof AbortController === 'undefined') {
    return fetch(input, init);
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    return await fetch(input, { ...init, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

export function setAccess(token: string | null) {
  access = token;
  if (!token) apiCache.clear();
}

export function setSessionId(id: string | null) {
  sessionId = id;
}

export function getSessionId(): string | null {
  return sessionId;
}

async function silentRefresh(): Promise<string | null> {
  if (!refreshInflight) {
    if (Date.now() < refreshFailedUntil) return null; // just failed — don't re-ping
    refreshInflight = (async () => {
      try {
        let r = await fetchWithTimeout(`${API}/v1/auth/refresh`, { method: 'POST', credentials: 'include' }, 7_000);
        if (!r.ok && typeof window !== 'undefined' && API_URL && !API_URL.startsWith(window.location.origin)) {
          r = await fetchWithTimeout(`${API_URL}/v1/auth/refresh`, { method: 'POST', credentials: 'include' }, 7_000);
        }
        if (!r.ok) {
          refreshFailedUntil = Date.now() + 10_000;
          return null;
        }
        const j = (await r.json()) as { accessToken?: string; sessionId?: string };
        if (j.sessionId) sessionId = j.sessionId;
        return (j.accessToken as string) ?? null;
      } catch {
        refreshFailedUntil = Date.now() + 10_000;
        return null;
      } finally {
        refreshInflight = null;
      }
    })();
  }
  const tok = await refreshInflight;
  access = tok;
  return tok;
}

export async function getAccess(): Promise<string | null> {
  if (access) return access;
  return silentRefresh();
}

// Authenticated fetch with Tier-1 LRU cache memory + in-flight deduplication:
// - Reuses cached JSON responses for idempotent GET requests across page hops.
// - Coalesces simultaneous identical GET requests into a single network call.
// - Invalidates matching resource groups on any write mutation or auth reset.
export async function apiFetch(path: string, init: RequestInit = {}): Promise<Response> {
  const method = (init.method ?? 'GET').toUpperCase();
  const cacheable = isCacheableGet(path, method, init);
  const cacheKey = `GET:${path}`;

  if (cacheable) {
    const cached = apiCache.get(cacheKey);
    if (cached) {
      return new Response(cached.body, {
        status: cached.status,
        statusText: cached.statusText,
        headers: cached.contentType ? { 'Content-Type': cached.contentType } : undefined,
      });
    }
  } else if (method !== 'GET') {
    apiCache.invalidatePrefix(resourceGroupPrefix(path));
    if (path.includes('/teammates') || path.includes('/auth') || path.includes('/account')) {
      apiCache.invalidatePrefix('GET:/v1/auth/me');
    }
  }

  const execute = async (): Promise<Response> => {
    const headers = new Headers(init.headers);
    if (!headers.has('Content-Type') && init.body !== undefined) headers.set('Content-Type', 'application/json');
    const reqTimeout =
      path.includes('/automate') || path.includes('/zero-day/hunt') || path.includes('/firmware')
        ? 45_000
        : 14_000;
    let tok = await getAccess();
    if (tok) headers.set('Authorization', `Bearer ${tok}`);
    let r = await fetchWithTimeout(`${API}${path}`, { ...init, headers, credentials: 'include' }, reqTimeout);
    if (r.status === 401) {
      access = null;
      apiCache.clear();
      tok = await silentRefresh();
      if (tok) {
        headers.set('Authorization', `Bearer ${tok}`);
        r = await fetchWithTimeout(`${API}${path}`, { ...init, headers, credentials: 'include' }, reqTimeout);
      }
    }
    return r;
  };

  if (!cacheable) {
    return execute();
  }

  const payload = await dedupeInflight(cacheKey, async () => {
    const r = await execute();
    const contentType = r.headers.get('content-type') ?? '';
    const isTextLike = contentType.includes('json') || contentType.startsWith('text/');
    if (r.ok && isTextLike) {
      const body = await r.text();
      const ttl = path === '/v1/auth/me' ? 15_000 : path.includes('/telemetry') || path.includes('/watchdog') ? 6_000 : 22_000;
      const entry = { status: r.status, statusText: r.statusText, contentType, body };
      apiCache.set(cacheKey, entry, Math.max(256, body.length * 2), ttl);
      return entry;
    }
    const body = await r.text();
    return { status: r.status, statusText: r.statusText, contentType, body };
  });

  return new Response(payload.body, {
    status: payload.status,
    statusText: payload.statusText,
    headers: payload.contentType ? { 'Content-Type': payload.contentType } : undefined,
  });
}

export async function logoutEverywhere(): Promise<void> {
  try {
    await apiFetch('/v1/auth/logout', { method: 'POST' });
  } catch {
    /* already gone */
  } finally {
    access = null;
    apiCache.clear();
  }
}

export function warmApiRoute(path: string): void {
  if (!access || typeof window === 'undefined') return;
  if (apiCache.peekEntry(`GET:${path}`)) return;
  void apiFetch(path).catch(() => {});
}

// Who is signed in? Resolves null when there is no live session (or the
// account vanished server-side). Used by the nav session chip and any UI that
// needs the user's name/role without re-asking the API in every panel.
export async function getMe(): Promise<{ username: string; email: string; role: string; orgId: string; totpEnrolled?: boolean } | null> {
  const tok = await getAccess();
  if (!tok) return null;
  try {
    const r = await apiFetch('/v1/auth/me');
    if (!r.ok) return null;
    const j = (await r.json()) as { user?: { username: string; email: string; role: string; orgId: string; totpEnrolled?: boolean } };
    return j.user ?? null;
  } catch {
    return null;
  }
}
