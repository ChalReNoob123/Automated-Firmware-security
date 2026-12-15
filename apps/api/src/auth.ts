import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import dotenv from 'dotenv';
import { isAccessRevoked } from './store.js';

dotenv.config();

// Short-lived access JWT + rotating refresh tokens, TOTP second step, temp token
// bridging login → 2FA. Revocation consults the persistent store (no more
// process-local denylist — safe across restarts and instances).
const ACCESS_SECRET = process.env.JWT_SECRET ?? 'dev-secret-change-me';
const REFRESH_SECRET = process.env.JWT_REFRESH_SECRET ?? 'dev-refresh-secret-change-me';

if ((!process.env.JWT_SECRET || !process.env.JWT_REFRESH_SECRET) && process.env.NODE_ENV === 'production') {
  throw new Error('JWT_SECRET and JWT_REFRESH_SECRET must be set in production');
}

export type Role = 'Owner' | 'Admin' | 'Analyst' | 'Viewer' | 'Auditor';
export type AccessClaims = { sub: string; org: string; role: Role; jti: string };

// Algorithm + audience pinning: never trust the token's own "alg" header, and
// require our audience so a token minted for another service can't be replayed here.
const ALG = 'HS256' as const;
const AUD = 'sentinelforge-api';

export function signAccess(user: { id: string; orgId: string; role: Role }) {
  const jti = crypto.randomUUID();
  const token = jwt.sign({ sub: user.id, org: user.orgId, role: user.role, jti }, ACCESS_SECRET, {
    expiresIn: '15m',
    issuer: 'sentinelforge',
    audience: AUD,
    algorithm: ALG,
  });
  return { token, jti };
}

export function signRefresh(user: { id: string }, days = 7) {
  const jti = crypto.randomUUID();
  const token = jwt.sign({ sub: user.id, jti }, REFRESH_SECRET, { expiresIn: `${days}d`, algorithm: ALG });
  return { token, jti, expiresAt: Date.now() + days * 24 * 60 * 60 * 1000 };
}

export function signTemp(userId: string) {
  return jwt.sign({ sub: userId, type: 'temp' }, ACCESS_SECRET, {
    expiresIn: '5m',
    issuer: 'sentinelforge',
    audience: AUD,
    algorithm: ALG,
  });
}

export async function verifyAccess(token: string): Promise<AccessClaims> {
  const p = jwt.verify(token, ACCESS_SECRET, {
    issuer: 'sentinelforge',
    audience: AUD,
    algorithms: [ALG], // rejects alg:none / RS256 confusion attempts
  }) as AccessClaims & { type?: string };
  if (await isAccessRevoked(p.jti)) throw new Error('revoked');
  return p;
}

export function verifyRefresh(token: string) {
  return jwt.verify(token, REFRESH_SECRET, { algorithms: [ALG] }) as { sub: string; jti: string };
}

export function verifyTemp(token: string) {
  const p = jwt.verify(token, ACCESS_SECRET, {
    issuer: 'sentinelforge',
    audience: AUD,
    algorithms: [ALG],
  }) as { sub: string; type?: string };
  if (p.type !== 'temp') throw new Error('not-temp');
  return p;
}

export function signInviteToken(userId: string, orgId: string) {
  return jwt.sign({ sub: userId, org: orgId, type: 'invite', jti: crypto.randomUUID() }, ACCESS_SECRET, {
    expiresIn: '24h',
    issuer: 'sentinelforge',
    audience: AUD,
    algorithm: ALG,
  });
}

export function verifyInviteToken(token: string) {
  const p = jwt.verify(token, ACCESS_SECRET, {
    issuer: 'sentinelforge',
    audience: AUD,
    algorithms: [ALG],
  }) as { sub: string; org: string; type?: string; jti?: string };
  if (p.type !== 'invite' || !p.jti) throw new Error('not-invite');
  return p as { sub: string; org: string; jti: string };
}

const COOKIE_ENC_KEY = crypto.createHash('sha256').update(`cookie-seal:${REFRESH_SECRET}`).digest();

/** Encrypt a refresh JWT with AES-256-GCM before persisting in an HTTP cookie. */
export function sealRefreshCookie(token: string): string {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', COOKIE_ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(token, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `sf1.${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
}

/** Decrypt and authenticate a sealed refresh cookie produced by sealRefreshCookie. */
export function unsealRefreshCookie(raw: string): string | null {
  if (!raw || !raw.startsWith('sf1.')) return null;
  const parts = raw.split('.');
  if (parts.length !== 4) return null;
  try {
    const [, ivB64, tagB64, ctB64] = parts;
    const iv = Buffer.from(ivB64, 'base64url');
    const tag = Buffer.from(tagB64, 'base64url');
    const ct = Buffer.from(ctB64, 'base64url');
    if (iv.length !== 12 || tag.length !== 16) return null;
    const decipher = crypto.createDecipheriv('aes-256-gcm', COOKIE_ENC_KEY, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(ct), decipher.final()]).toString('utf8');
  } catch {
    return null;
  }
}

export async function exchangeOAuthAuthorizationCode(
  provider: 'google' | 'github',
  cfg: { clientId: string; clientSecret: string; callbackUrl: string },
  code: string
): Promise<{ email: string; suggestedName: string }> {
  if (provider === 'google') {
    const tokRes = await fetch('https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      signal: AbortSignal.timeout(10_000),
      body: new URLSearchParams({
        code,
        client_id: cfg.clientId,
        client_secret: cfg.clientSecret,
        redirect_uri: cfg.callbackUrl,
        grant_type: 'authorization_code',
      }),
    });
    const tokJson = (await tokRes.json()) as { access_token?: string };
    if (!tokRes.ok || !tokJson.access_token) throw new Error('Google token exchange failed');
    const uRes = await fetch('https://openidconnect.googleapis.com/v1/userinfo', {
      headers: { Authorization: `Bearer ${tokJson.access_token}` },
      signal: AbortSignal.timeout(10_000),
    });
    const uJson = (await uRes.json()) as { email?: string; email_verified?: boolean; name?: string };
    if (!uJson.email || uJson.email_verified === false) throw new Error('Google verified email unavailable');
    const email = uJson.email.toLowerCase();
    const suggestedName = (uJson.name || email.split('@')[0] || 'operator').replace(/[^a-zA-Z0-9_.-]/g, '_');
    return { email, suggestedName };
  }

  const tokRes = await fetch('https://github.com/login/oauth/access_token', {
    method: 'POST',
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
    signal: AbortSignal.timeout(10_000),
    body: JSON.stringify({
      client_id: cfg.clientId,
      client_secret: cfg.clientSecret,
      code,
      redirect_uri: cfg.callbackUrl,
    }),
  });
  const tokJson = (await tokRes.json()) as { access_token?: string; error?: string; error_description?: string };
  if (!tokRes.ok || !tokJson.access_token) {
    throw new Error(tokJson.error_description || tokJson.error || 'GitHub token exchange failed');
  }
  const ghHeaders = {
    Authorization: `Bearer ${tokJson.access_token}`,
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': 'SentinelForge-OAuth',
  };
  const [uRes, eRes] = await Promise.all([
    fetch('https://api.github.com/user', { headers: ghHeaders, signal: AbortSignal.timeout(10_000) }),
    fetch('https://api.github.com/user/emails', { headers: ghHeaders, signal: AbortSignal.timeout(10_000) }),
  ]);
  if (!uRes.ok) throw new Error(`GitHub user profile request failed (${uRes.status})`);
  const uJson = (await uRes.json()) as { login?: string; email?: string };
  const eJson = eRes.ok ? ((await eRes.json()) as { email: string; primary: boolean; verified: boolean }[]) : [];
  const verifiedPrimary = Array.isArray(eJson) ? eJson.find((x) => x.verified && x.primary) ?? eJson.find((x) => x.verified) : null;
  const email = (verifiedPrimary?.email ?? uJson.email ?? '').toLowerCase();
  if (!email) throw new Error('GitHub verified email unavailable');
  const suggestedName = (uJson.login || email.split('@')[0] || 'operator').replace(/[^a-zA-Z0-9_.-]/g, '_');
  return { email, suggestedName };
}
