import { describe, expect, it } from 'vitest';
import request from 'supertest';
import speakeasy from 'speakeasy';
import { createHash } from 'node:crypto';
import { app } from '../src/app.js';
import { TEST_PASSWORD, WRONG_PASSWORD } from './testCredentials.js';

const api = request(app);

async function setupUser(prefix: string) {
  const u = `${prefix}_${Date.now()}_${Math.random().toString(16).slice(2, 6)}`;
  await api.post('/v1/auth/signup').send({ orgName: `org-${u}`, username: u, email: `${u}@t.test`, password: TEST_PASSWORD }).expect(201);
  const lg = await api.post('/v1/auth/login').send({ identifier: `${u}@t.test`, password: TEST_PASSWORD }).expect(200);
  const code = speakeasy.totp({ secret: lg.body.manualKey, encoding: 'base32' });
  const v = await api.post('/v1/auth/verify-2fa').send({ tempToken: lg.body.tempToken, code }).expect(200);
  return { username: u, email: `${u}@t.test`, token: v.body.accessToken as string };
}

describe('Round-2 defensive security boundary regressions', () => {
  it('blocks Viewer from using shared org x-attestation-id on scan/exec endpoints and SIEM audit streams', async () => {
    const owner = await setupUser('r2own');
    const inv = await api
      .post('/v1/auth/invite')
      .set('Authorization', `Bearer ${owner.token}`)
      .send({ email: `r2v_${Date.now()}@t.test`, username: `r2v_${Date.now()}`, role: 'Viewer' })
      .expect(201);

    const dev = (await api.post('/v1/devices').set('Authorization', `Bearer ${owner.token}`).send({ name: 'Target', transport: 'usb' }).expect(201)).body;
    const att = (
      await api
        .post('/v1/attestations')
        .set('Authorization', `Bearer ${owner.token}`)
        .send({ deviceId: dev.id, scope: 'rbac gate check', legalBasis: 'owner asset' })
        .expect(201)
    ).body;

    const vEmail = `r2v2_${Date.now()}@t.test`;
    const inv2 = await api
      .post('/v1/auth/invite')
      .set('Authorization', `Bearer ${owner.token}`)
      .send({ email: vEmail, username: `r2v2_${Date.now()}`, role: 'Viewer' })
      .expect(201);
    expect(inv.status).toBe(201);

    const vl = await api.post('/v1/auth/login').send({ identifier: vEmail, password: inv2.body.tempPassword }).expect(200);
    const vv = await api
      .post('/v1/auth/verify-2fa')
      .send({ tempToken: vl.body.tempToken, code: speakeasy.totp({ secret: vl.body.manualKey, encoding: 'base32' }) })
      .expect(200);
    const viewerToken = vv.body.accessToken as string;

    await api
      .post('/v1/firmware?version=1.0')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('x-attestation-id', att.id)
      .set('Content-Type', 'application/octet-stream')
      .send(Buffer.alloc(32, 1))
      .expect(403);

    await api
      .post('/v1/pipeline/runs')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('x-attestation-id', att.id)
      .send({ profile: 'demo' })
      .expect(403);

    await api
      .post('/v1/emulator/sessions')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('x-attestation-id', att.id)
      .send({ arch: 'arm' })
      .expect(403);

    await api
      .post('/v1/patch/verify')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('x-attestation-id', att.id)
      .send({ oldHex: '00', newHex: '01' })
      .expect(403);

    await api.get('/v1/ops/siem/stream').set('Authorization', `Bearer ${viewerToken}`).expect(403);
    await api.get('/v1/ops/siem/live').set('Authorization', `Bearer ${viewerToken}`).expect(403);
  }, 60000);

  it('blocks percent-encoded XSS query probes, SAML RelayState replay, and mixed-case brute-force', async () => {
    const owner = await setupUser('r2sec');
    await api.get('/v1/findings?q=%3Cscript%3Ealert(1)%3C/script%3E').set('Authorization', `Bearer ${owner.token}`).expect(400);
    await api.get('/v1/findings?p=%252e%252e%2Fetc%2Fpasswd').set('Authorization', `Bearer ${owner.token}`).expect(400);

    process.env.SSO_SHARED_SECRET = 'round2-test-sso-secret-key';
    try {
      const sso = await api.get('/v1/auth/sso/saml').expect(200);
      const assertionHmac = createHash('sha256')
        .update(`${owner.email}:${sso.body.state}:${process.env.SSO_SHARED_SECRET}`)
        .digest('hex');
      await api.post('/v1/auth/sso/callback').send({ email: owner.email, state: sso.body.state, assertionHmac }).expect(200);
      // Single-use RelayState replay must fail closed
      await api.post('/v1/auth/sso/callback').send({ email: owner.email, state: sso.body.state, assertionHmac }).expect(401);
    } finally {
      delete process.env.SSO_SHARED_SECRET;
    }

    let got429 = false;
    for (let i = 0; i < 12; i++) {
      const id = i % 2 === 0 ? owner.email : owner.email.toUpperCase();
      const res = await api.post('/v1/auth/login').send({ identifier: id, password: WRONG_PASSWORD });
      if (res.status === 429) {
        got429 = true;
        break;
      }
    }
    expect(got429).toBe(true);
  }, 60000);
});
