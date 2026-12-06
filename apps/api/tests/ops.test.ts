import { describe, expect, it } from 'vitest';
import request from 'supertest';
import speakeasy from 'speakeasy';
import jwt from 'jsonwebtoken';
import { createHash } from 'node:crypto';
import { app } from '../src/app.js';
import { DEV_JWT_SECRET, TEST_PASSWORD } from './testCredentials.js';

const api = request(app);
const SECRET = process.env.JWT_SECRET ?? DEV_JWT_SECRET;

async function setupAuthedDevice(username: string) {
  const email = `${username}@t.test`;
  await api.post('/v1/auth/signup').send({ orgName: `org-${username}`, username, email, password: TEST_PASSWORD }).expect(201);
  const login = await api.post('/v1/auth/login').send({ identifier: email, password: TEST_PASSWORD }).expect(200);
  const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
  const v = await api.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
  const token = v.body.accessToken as string;
  const dev = (await api.post('/v1/devices').set('Authorization', `Bearer ${token}`).send({ name: 'iot-gw', transport: 'wifi' }).expect(201)).body;
  const att = (await api.post('/v1/attestations').set('Authorization', `Bearer ${token}`).send({ deviceId: dev.id, scope: 'audit', legalBasis: 'owner-lab' }).expect(201)).body;
  return { token, deviceId: dev.id as string, attId: att.id as string };
}

describe('security ops: SIEM, 24/7 watchdog, signed update & spatial presence', () => {
  it('streams hash-chained SIEM events and verifies chain integrity', async () => {
    const u = await setupAuthedDevice(`ops${Date.now()}`);
    const stream = await api.get('/v1/ops/siem/stream').set('Authorization', `Bearer ${u.token}`).expect(200);
    expect(stream.body.chain.intact).toBe(true);
    expect(stream.body.events.length).toBeGreaterThan(0);

    const verify = await api.get('/v1/ops/audit/verify').set('Authorization', `Bearer ${u.token}`).expect(200);
    expect(verify.body.intact).toBe(true);
  });

  it('reports 24/7 watchdog metrics and supports endpoint pentest audits', async () => {
    const u = await setupAuthedDevice(`wd${Date.now()}`);
    const wd = await api.get('/v1/ops/watchdog/status').set('Authorization', `Bearer ${u.token}`).expect(200);
    expect(wd.body.healthy).toBe(true);
    expect(typeof wd.body.metrics.p95LatencyMs).toBe('number');

    const pentest = await api
      .post('/v1/ops/pentest/run')
      .set('Authorization', `Bearer ${u.token}`)
      .set('x-attestation-id', u.attId)
      .send({ deviceId: u.deviceId, openPorts: [23], tlsVersion: 'TLSv1.3', secureBootEnabled: true })
      .expect(200);
    expect(pentest.body.overallPosture).toBe('critical-exposure');
  });

  it('signs and verifies an update package via /v1/patch/sign-manifest and /verify-package', async () => {
    const u = await setupAuthedDevice(`pkg${Date.now()}`);
    const payloadHex = Buffer.from('SAFE-FIRMWARE-2.0').toString('hex');
    const signed = await api
      .post('/v1/patch/sign-manifest')
      .set('Authorization', `Bearer ${u.token}`)
      .set('x-attestation-id', u.attId)
      .send({ payloadHex, version: '2.0.0', rollbackCounter: 2, segment: 'prod' })
      .expect(200);

    const verified = await api
      .post('/v1/patch/verify-package')
      .set('Authorization', `Bearer ${u.token}`)
      .set('x-attestation-id', u.attId)
      .send({
        payloadHex,
        version: '2.0.0',
        rollbackCounter: 2,
        previousCounter: 1,
        sha256: signed.body.sha256,
        segment: 'prod',
        signatureBase64: signed.body.signatureBase64,
        publicKeyPem: signed.body.publicKeyPem,
      })
      .expect(200);
    expect(verified.body.authentic).toBe(true);
    expect(verified.body.verdict).toBe('verified');
  });

  it('tracks org-scoped spatial collaboration presence', async () => {
    const u = await setupAuthedDevice(`xr${Date.now()}`);
    await api
      .post('/v1/ops/spatial/presence')
      .set('Authorization', `Bearer ${u.token}`)
      .send({ username: 'xr-op', selectedBlockId: `dev:${u.deviceId}`, cursor: [1, 2, 3] })
      .expect(200);
    const list = await api.get('/v1/ops/spatial/presence').set('Authorization', `Bearer ${u.token}`).expect(200);
    expect(list.body.peers.some((p: { username: string }) => p.username === 'xr-op')).toBe(true);
  });

  it('enforces read:audit RBAC on audit verification and watchdog triggers', async () => {
    const auditor = jwt.sign({ sub: 'aud-1', org: 'org-1', role: 'Auditor', jti: 'j-aud' }, SECRET, {
      expiresIn: '15m',
      issuer: 'sentinelforge',
      audience: 'sentinelforge-api',
    });
    const viewer = jwt.sign({ sub: 'view-1', org: 'org-1', role: 'Viewer', jti: 'j-view' }, SECRET, {
      expiresIn: '15m',
      issuer: 'sentinelforge',
      audience: 'sentinelforge-api',
    });
    await api.get('/v1/ops/audit/verify').set('Authorization', `Bearer ${auditor}`).expect(200);
    await api.get('/v1/ops/audit/verify').set('Authorization', `Bearer ${viewer}`).expect(403);
    await api.post('/v1/ops/watchdog/check').set('Authorization', `Bearer ${viewer}`).expect(403);
  });

  it('supports single-use signed invite acceptance, SSO state verification, and org latest graph', async () => {
    const u = await setupAuthedDevice(`inv${Date.now()}`);
    const uname = `invitee${Date.now()}`;
    const inv = await api
      .post('/v1/auth/invite')
      .set('Authorization', `Bearer ${u.token}`)
      .send({ email: `${uname}@t.test`, username: uname, role: 'Analyst' })
      .expect(201);
    expect(inv.body.inviteToken).toBeTruthy();

    const accepted = await api
      .post('/v1/auth/accept-invite')
      .send({ inviteToken: inv.body.inviteToken, password: TEST_PASSWORD + '!9A' })
      .expect(200);
    expect(accepted.body.step).toBe('enroll');
    expect(accepted.body.manualKey).toBeTruthy();

    // Replay of single-use invite token must fail
    await api
      .post('/v1/auth/accept-invite')
      .send({ inviteToken: inv.body.inviteToken, password: TEST_PASSWORD + '!9A' })
      .expect(401);

    // SSO handshake + callback verification
    process.env.SSO_SHARED_SECRET = 'test-sso-shared-secret';
    try {
      const sso = await api.get('/v1/auth/sso/saml').expect(200);
      const assertionHmac = createHash('sha256')
        .update(`${uname}@t.test:${sso.body.state}:${process.env.SSO_SHARED_SECRET}`)
        .digest('hex');
      const cb = await api
        .post('/v1/auth/sso/callback')
        .send({ email: `${uname}@t.test`, state: sso.body.state, assertionHmac })
        .expect(200);
      expect(cb.body.accessToken).toBeTruthy();
    } finally {
      delete process.env.SSO_SHARED_SECRET;
    }

    // Graph build + latest persistence
    await api
      .post('/v1/graph/build')
      .set('Authorization', `Bearer ${u.token}`)
      .send({ taintPaths: [{ source: 'recv', sink: 'system', path: ['recv', 'system'] }] })
      .expect(201);
    const latest = await api.get('/v1/graph/latest').set('Authorization', `Bearer ${u.token}`).expect(200);
    expect(latest.body.paths.length).toBe(1);
  });

  it('surfaces binary entropy, ELF hardening, and enriched SBOM components on uploaded firmware runs', async () => {
    const u = await setupAuthedDevice(`fw${Date.now()}`);
    const elf = Buffer.alloc(128);
    elf.writeUInt32LE(0x464c457f, 0);
    elf[4] = 2;
    elf[5] = 1;
    elf.writeUInt16LE(2, 16);
    elf.writeUInt16LE(62, 18);
    Buffer.from('OpenSSL 3.0.12\nBusyBox v1.36.1\n').copy(elf, 64);

    const fw = await api
      .post('/v1/firmware?version=3.0.12-test')
      .set('Authorization', `Bearer ${u.token}`)
      .set('x-attestation-id', u.attId)
      .set('Content-Type', 'application/octet-stream')
      .send(elf)
      .expect(201);

    const queued = await api
      .post('/v1/pipeline/runs')
      .set('Authorization', `Bearer ${u.token}`)
      .set('x-attestation-id', u.attId)
      .send({ firmwareId: fw.body.id })
      .expect(202);

    let runDoc: {
      status: string;
      artifacts?: {
        entropy?: { overallEntropy: number };
        hardening?: { pie: boolean; relro: boolean };
        sbomComponents?: { name: string; version: string }[];
      };
    } | null = null;
    for (let i = 0; i < 40; i++) {
      await new Promise((r) => setTimeout(r, 100));
      const g = await api.get(`/v1/pipeline/runs/${queued.body.runId}`).set('Authorization', `Bearer ${u.token}`).expect(200);
      runDoc = g.body;
      if (runDoc?.status === 'done' || runDoc?.status === 'failed') break;
    }
    expect(runDoc?.status).toBe('done');
    expect(typeof runDoc?.artifacts?.entropy?.overallEntropy).toBe('number');
    expect(runDoc?.artifacts?.hardening?.pie).toBe(false);
    expect(runDoc?.artifacts?.sbomComponents?.some((c) => c.name === 'openssl' && c.version === '3.0.12')).toBe(true);
    expect(typeof runDoc?.artifacts?.intel?.attackSurfaceScore).toBe('number');

    const fleetChat = await api
      .post('/v1/copilot/chat')
      .set('Authorization', `Bearer ${u.token}`)
      .send({ message: 'summarize my fleet posture' })
      .expect(200);
    expect(String(fleetChat.body.reply)).toContain('registered device');

    const siemChat = await api
      .post('/v1/copilot/chat')
      .set('Authorization', `Bearer ${u.token}`)
      .send({ message: 'check SIEM alerts and watchdog' })
      .expect(200);
    expect(String(siemChat.body.reply)).toContain('SIEM hash chain');
  });
});
