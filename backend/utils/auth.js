import crypto from 'crypto';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import db from '../config/db.js';
import dotenv from 'dotenv';

dotenv.config();

const EPHEMERAL_ACCESS_FALLBACK = crypto.randomBytes(32).toString('hex');
const EPHEMERAL_REFRESH_FALLBACK = crypto.randomBytes(32).toString('hex');
if (process.env.NODE_ENV === 'production' && (!process.env.JWT_SECRET || !process.env.JWT_REFRESH_SECRET)) {
  throw new Error('FATAL: JWT_SECRET and JWT_REFRESH_SECRET must be set in production');
}
const JWT_SECRET = process.env.JWT_SECRET || EPHEMERAL_ACCESS_FALLBACK;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET || EPHEMERAL_REFRESH_FALLBACK;

export const hashPassword = async (pw) => {
  return await bcrypt.hash(pw, 14);
};

export const verifyPassword = async (pw, hashed) => {
  return await bcrypt.compare(pw, hashed);
};

export const signAccessToken = (user) => {
  const jti = crypto.randomUUID();
  const token = jwt.sign(
    { sub: user.id, username: user.username, role: user.role, jti },
    JWT_SECRET,
    { algorithm: 'HS256', expiresIn: '15m', issuer: 'sentinelgrid' }
  );
  return { token, jti };
};

export const signRefreshToken = (user, days = 7) => {
  const jti = crypto.randomUUID();
  const expiresAt = Date.now() + days * 24 * 60 * 60 * 1000;
  const token = jwt.sign(
    { sub: user.id, username: user.username, jti },
    JWT_REFRESH_SECRET,
    { algorithm: 'HS256', expiresIn: `${days}d` }
  );
  
  db.prepare('INSERT INTO refresh_tokens (jti, user_id, username, expires_at) VALUES (?, ?, ?, ?)')
    .run(jti, user.id, user.username, expiresAt);
    
  return { token, jti, expiresAt };
};

export const verifyJWT = (token) => {
  return jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'], issuer: 'sentinelgrid' });
};

export const verifyRefreshToken = (token) => {
  return jwt.verify(token, JWT_REFRESH_SECRET, { algorithms: ['HS256'] });
};

export const signTempToken = (userId) => {
  return jwt.sign({ sub: userId, type: 'temp' }, JWT_SECRET, { algorithm: 'HS256', expiresIn: '5m' });
};

export const verifyTempToken = (token) => {
  const p = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
  if (p.type !== 'temp') throw new Error('Not a temp token');
  return p;
};

export const isAccessTokenRevoked = (jti) => {
  return !!db.prepare('SELECT 1 FROM revoked_access_tokens WHERE jti=?').get(jti);
};

export const revokeRefreshToken = (jti) => {
  db.prepare('UPDATE refresh_tokens SET revoked=1 WHERE jti=?').run(jti);
};

export const revokeAccessToken = (jti, exp) => {
  db.prepare('INSERT OR IGNORE INTO revoked_access_tokens (jti, expires_at) VALUES (?, ?)').run(jti, exp * 1000);
};

const COOKIE_ENC_KEY = crypto.createHash('sha256').update(`cookie-seal:${JWT_REFRESH_SECRET}`).digest();

export const sealRefreshCookie = (token) => {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', COOKIE_ENC_KEY, iv);
  const encrypted = Buffer.concat([cipher.update(String(token), 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `sf1.${iv.toString('base64url')}.${tag.toString('base64url')}.${encrypted.toString('base64url')}`;
};

export const unsealRefreshCookie = (raw) => {
  if (!raw || typeof raw !== 'string' || !raw.startsWith('sf1.')) return null;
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
};
