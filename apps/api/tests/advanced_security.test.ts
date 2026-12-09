import { describe, expect, it, vi } from 'vitest';
import type { Request, Response } from 'express';
import request from 'supertest';
import speakeasy from 'speakeasy';
import { app } from '../src/app.js';
import { pathAndHeaderGuard } from '../src/middleware/security.js';
import { TEST_PASSWORD } from './testCredentials.js';

const api = request(app);

describe('Advanced+ security hardening controls', () => {
  it('blocks path traversal, SSRF metadata probes, and HTTP smuggling headers at the edge', async () => {
    const trav = await api.get('/v1/auth/../../etc/passwd').expect(400);
    expect(trav.body.error).toMatch(/Malformed|unsafe/i);

    const ssrf = await api.get('/v1/modules?probe=http://169.254.169.254/latest/meta-data').expect(400);
    expect(ssrf.body.error).toMatch(/Malformed|unsafe/i);

    // Node's HTTP parser rejects conflicting CL+TE sockets at 400; verify our Express guard directly too.
    const status = vi.fn().mockReturnThis();
    const json = vi.fn().mockReturnThis();
    const next = vi.fn();
    pathAndHeaderGuard(
      {
        headers: { 'content-length': '12', 'transfer-encoding': 'chunked' },
        originalUrl: '/v1/auth/login',
        url: '/v1/auth/login',
        ip: '127.0.0.1',
      } as unknown as Request,
      { status, json } as unknown as Response,
      next,
    );
    expect(status).toHaveBeenCalledWith(400);
    expect(next).not.toHaveBeenCalled();
  });

  it('enforces application/json on non-empty mutations and blocks cross-site origin/fetch refresh', async () => {
    const mime = await api.post('/v1/auth/login').set('Content-Type', 'text/plain').send('identifier=a').expect(415);
    expect(mime.body.error).toMatch(/application\/json/i);

    const corsBlock = await api
      .post('/v1/auth/refresh')
      .set('Origin', 'https://evil-attacker.example')
      .expect(403);
    expect(corsBlock.body.error).toMatch(/CORS|Cross-site/i);

    const fetchBlock = await api
      .post('/v1/auth/refresh')
      .set('Sec-Fetch-Site', 'cross-site')
      .expect(403);
    expect(fetchBlock.body.error).toMatch(/Cross-site/i);
  });

  it('serves Advanced+ security posture telemetry and includes symbolic/crypto/kernel capabilities', async () => {
    const email = `adv${Date.now()}@t.test`;
    await api.post('/v1/auth/signup').send({ orgName: 'adv-org', username: `adv${Date.now()}`, email, password: TEST_PASSWORD }).expect(201);
    const login = await api.post('/v1/auth/login').send({ identifier: email, password: TEST_PASSWORD }).expect(200);
    const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
    const v = await api.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
    const token = v.body.accessToken as string;

    const posture = await api.get('/v1/ops/security-posture').set('Authorization', `Bearer ${token}`).expect(200);
    expect(posture.body.tier).toBe('Advanced+');
    expect(posture.body.siemChainIntact).toBe(true);
    expect(posture.body.controls.length).toBeGreaterThanOrEqual(7);
    expect(posture.headers['cache-control']).toBe('no-store');
    expect(posture.headers['x-permitted-cross-domain-policies']).toBe('none');

    const caps = await api.get('/v1/capabilities').expect(200);
    expect(caps.body.engines).toContain('symbolic-constraints');
    expect(caps.body.engines).toContain('crypto-audit');
    expect(caps.body.engines).toContain('kernel-hardening');

    await api.get('/v1/system/connected-devices').expect(401);
    const conn = await api.get('/v1/system/connected-devices').set('Authorization', `Bearer ${token}`).expect(200);
    expect(conn.body.ok).toBe(true);
    expect(Array.isArray(conn.body.devices)).toBe(true);
    expect(typeof conn.body.counts?.usb).toBe('number');
    expect(typeof conn.body.counts?.wireless).toBe('number');
  });
});
