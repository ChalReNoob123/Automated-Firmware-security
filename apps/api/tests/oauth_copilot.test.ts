import { describe, expect, it } from 'vitest';
import request from 'supertest';
import speakeasy from 'speakeasy';
import { app } from '../src/app.js';
import { TEST_PASSWORD } from './testCredentials.js';

const api = request(app);
const PW = TEST_PASSWORD;
const S = Date.now();

async function signupAndAttest(suffix: string) {
  const username = `op_${suffix}_${S}`;
  const email = `${username}@sf.test`;
  await api.post('/v1/auth/signup').send({ orgName: `org-${username}`, username, email, password: PW }).expect(201);
  const login = await api.post('/v1/auth/login').send({ identifier: email, password: PW }).expect(200);
  const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
  const ver = await api.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
  const token = ver.body.accessToken as string;

  const dev = await api
    .post('/v1/devices')
    .set('Authorization', `Bearer ${token}`)
    .send({ name: 'Gateway-X1', transport: 'usb' })
    .expect(201);
  const deviceId = dev.body.id as string;

  const att = await api
    .post('/v1/attestations')
    .set('Authorization', `Bearer ${token}`)
    .send({ deviceId, scope: 'audit+fuzz', legalBasis: 'owner-lab-test' })
    .expect(201);
  const attestationId = att.body.id as string;

  const fw = await api
    .post('/v1/firmware?version=2.1.0&deviceId=' + encodeURIComponent(deviceId))
    .set('Authorization', `Bearer ${token}`)
    .set('x-attestation-id', attestationId)
    .set('Content-Type', 'application/octet-stream')
    .send(Buffer.from('ELF-MOCK-IMAGE strcpy system /bin/sh openssl/3.0.1', 'utf8'))
    .expect(201);

  return { token, attestationId, deviceId, firmwareId: fw.body.id as string };
}

describe('Google & GitHub OAuth endpoints', () => {
  it('exposes google & github oauth start endpoints and rejects unknown providers', async () => {
    const g = await api.get('/v1/auth/oauth/google/start?mode=login&format=json').expect(200);
    expect(g.body.provider).toBe('google');
    expect(typeof g.body.configured).toBe('boolean');
    expect(String(g.body.callbackUrl)).toContain('/v1/auth/oauth/google/callback');

    const gh = await api.get('/v1/auth/oauth/github/start?mode=signup&format=json').expect(200);
    expect(gh.body.provider).toBe('github');
    expect(typeof gh.body.configured).toBe('boolean');
    expect(String(gh.body.callbackUrl)).toContain('/v1/auth/oauth/github/callback');
    expect(String(gh.body.createAppUrl ?? '')).toContain('github.com/settings/applications/new');

    await api.get('/v1/auth/oauth/bitbucket/start').expect(400);
  });

  it('exposes /v1/auth/oauth/status and redirects failed callbacks cleanly', async () => {
    const st = await api.get('/v1/auth/oauth/status').expect(200);
    expect(typeof st.body.google?.configured).toBe('boolean');
    expect(typeof st.body.google?.clientIdConfigured).toBe('boolean');
    expect(Array.isArray(st.body.google?.missingEnv)).toBe(true);
    expect(typeof st.body.github?.configured).toBe('boolean');
    expect(String(st.body.google?.callbackUrl)).toContain('/v1/auth/oauth/google/callback');
    expect(String(st.body.github?.callbackUrl)).toContain('/v1/auth/oauth/github/callback');

    const r = await api.get('/v1/auth/oauth/google/callback?code=fake&state=bad').expect(302);
    expect(String(r.headers.location)).toContain('/login?oauth=error');

    const denied = await api.get('/v1/auth/oauth/github/callback?error=access_denied').expect(302);
    expect(String(denied.headers.location)).toContain('/login?oauth=error&provider=github&reason=access_denied');
  });

  it('verifies Google RS256 ID tokens against JWK keys and rejects wrong audience or unverified email', async () => {
    const { generateKeyPairSync } = await import('node:crypto');
    const jwt = (await import('jsonwebtoken')).default;
    const { verifyGoogleIdToken } = await import('../src/routes/auth.js');

    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const jwk = { ...(publicKey.export({ format: 'jwk' }) as Record<string, unknown>), kid: 'test-kid-1', alg: 'RS256', use: 'sig' };
    const clientId = '241072188998-test.apps.googleusercontent.com';

    const validTok = jwt.sign(
      { email: 'Operator@Example.com', email_verified: true, name: 'Test Operator' },
      privateKey,
      { algorithm: 'RS256', keyid: 'test-kid-1', audience: clientId, issuer: 'https://accounts.google.com', expiresIn: '10m' }
    );
    const parsed = await verifyGoogleIdToken(validTok, clientId, async () => [jwk]);
    expect(parsed.email).toBe('operator@example.com');

    const badAudTok = jwt.sign(
      { email: 'Operator@Example.com', email_verified: true },
      privateKey,
      { algorithm: 'RS256', keyid: 'test-kid-1', audience: 'wrong-client', issuer: 'https://accounts.google.com', expiresIn: '10m' }
    );
    await expect(verifyGoogleIdToken(badAudTok, clientId, async () => [jwk])).rejects.toThrow();

    const unverifiedTok = jwt.sign(
      { email: 'Operator@Example.com', email_verified: false },
      privateKey,
      { algorithm: 'RS256', keyid: 'test-kid-1', audience: clientId, issuer: 'https://accounts.google.com', expiresIn: '10m' }
    );
    await expect(verifyGoogleIdToken(unverifiedTok, clientId, async () => [jwk])).rejects.toThrow(/verified/i);
  });
});

describe('Autonomous Security Copilot (/v1/copilot/automate)', () => {
  it('requires authentication and attestation for mutating playbooks', async () => {
    await api.post('/v1/copilot/automate').send({ playbook: 'full-device-sweep' }).expect(401);
  });

  it('executes full-device-sweep end-to-end across firmware pipeline, Digital Twin, MCP fuzzing, endpoint audit & SIEM', async () => {
    const { token, attestationId, deviceId, firmwareId } = await signupAndAttest('auto');

    await api
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${token}`)
      .send({ playbook: 'full-device-sweep', deviceId, firmwareId })
      .expect(403);

    const res = await api
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', attestationId)
      .send({ playbook: 'full-device-sweep', deviceId, firmwareId })
      .expect(200);

    expect(res.body.playbook).toBe('full-device-sweep');
    expect(typeof res.body.sessionId).toBe('string');
    expect(typeof res.body.pipelineRunId).toBe('string');
    expect(Array.isArray(res.body.steps)).toBe(true);
    expect(res.body.steps.length).toBeGreaterThanOrEqual(4);
    expect(res.body.citations.some((c: { server: string }) => c.server === 'fuzz-orchestrator-mcp')).toBe(true);
  });

  it('runs read-only triage-and-verify with auth alone and recognizes automation chat intent', async () => {
    const { token } = await signupAndAttest('triage');

    const chat = await api
      .post('/v1/copilot/chat')
      .set('Authorization', `Bearer ${token}`)
      .send({ message: 'automate full device security sweep' })
      .expect(200);
    expect(chat.body.suggestedPlaybook).toBe('full-device-sweep');

    const tri = await api
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${token}`)
      .send({ playbook: 'triage-and-verify' })
      .expect(200);
    expect(tri.body.steps.length).toBe(1);
    expect(tri.body.steps[0].id).toBe('triage-siem');
  });

  it('blocks cross-tenant deviceId access and enforces RBAC on copilot automation & network pentests', async () => {
    const a = await signupAndAttest('tenantA');
    const b = await signupAndAttest('tenantB');

    await api
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${a.token}`)
      .set('x-attestation-id', a.attestationId)
      .send({ playbook: 'audit-endpoints', deviceId: b.deviceId })
      .expect(404);

    // Invite a read-only Viewer in tenantA and prove Viewer cannot run mutating automation or pentests
    const inv = await api
      .post('/v1/auth/invite')
      .set('Authorization', `Bearer ${a.token}`)
      .send({ email: `viewer_${S}@sf.test`, username: `viewer_${S}`, role: 'Viewer' })
      .expect(201);
    const vLogin = await api
      .post('/v1/auth/login')
      .send({ identifier: `viewer_${S}@sf.test`, password: inv.body.tempPassword })
      .expect(200);
    const vCode = speakeasy.totp({ secret: vLogin.body.manualKey, encoding: 'base32' });
    const vVer = await api.post('/v1/auth/verify-2fa').send({ tempToken: vLogin.body.tempToken, code: vCode }).expect(200);
    const viewerToken = vVer.body.accessToken as string;

    await api
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('x-attestation-id', a.attestationId)
      .send({ playbook: 'full-device-sweep' })
      .expect(403);

    await api
      .post('/v1/ops/pentest/run')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('x-attestation-id', a.attestationId)
      .send({ deviceId: a.deviceId })
      .expect(403);
  });
});
