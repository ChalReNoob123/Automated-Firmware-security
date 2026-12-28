// Deep security-hardening regressions: atomic token rotation/replay,
// cross-tenant reference validation, honest omitted-input reporting, CVE
// negative-result gating on registry outages, SSE tenant scoping, SSO state
// expiry, paginated audit-chain verification, and generic error leakage.
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import request from 'supertest';
import speakeasy from 'speakeasy';
import { createHash, createHmac } from 'node:crypto';
import { app } from '../src/app.js';
import { clearCveCacheForTest, setCveFetchForTest, verifyCveOnline } from '../src/intel.js';
import { consumeOneTimeToken, consumeRefresh, createOrg, createUser, storeRefresh } from '../src/store.js';
import { siemRecordVisibleToOrg } from '../src/routes/securityOps.js';
import { hashSiemEntry, verifySiemRowBatches, type SiemChainRow } from '../src/db.js';
import { TEST_PASSWORD } from './testCredentials.js';

const api = request(app);

function stamp(prefix: string): string {
  return `${prefix}_${Date.now()}_${Math.random().toString(16).slice(2, 8)}`;
}

function setCookieList(res: request.Response): string[] {
  const raw = res.headers['set-cookie'];
  if (!raw) return [];
  return Array.isArray(raw) ? raw : [raw];
}

async function setupUser(prefix: string) {
  const username = stamp(prefix);
  const email = `${username}@t.test`;
  await api
    .post('/v1/auth/signup')
    .send({ orgName: `org-${username}`, username, email, password: TEST_PASSWORD })
    .expect(201);
  const login = await api.post('/v1/auth/login').send({ identifier: email, password: TEST_PASSWORD }).expect(200);
  const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
  const verified = await api.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
  const token = verified.body.accessToken as string;
  const me = await api.get('/v1/auth/me').set('Authorization', `Bearer ${token}`).expect(200);
  return { username, email, token, orgId: me.body.orgId as string };
}

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function hostOf(input: string | URL | Request): string {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
  return new URL(raw).hostname;
}

function sampleChain(count: number, startAt = 1_700_000_000_000): SiemChainRow[] {
  const rows: SiemChainRow[] = [];
  let prevHash = '0'.repeat(64);
  for (let i = 0; i < count; i++) {
    const seq = i + 1;
    const base = {
      event: `audit-event-${seq}`,
      severity: 'info' as const,
      orgId: '00000000-0000-0000-0000-000000000001',
      userId: null,
      targetId: null,
      ip: null,
      at: new Date(startAt + seq * 1000).toISOString(),
      prevHash,
    };
    const entryHash = hashSiemEntry(base);
    rows.push({ seq, ...base, entryHash });
    prevHash = entryHash;
  }
  return rows;
}

describe('Deep hardening regressions', () => {
  beforeEach(() => {
    clearCveCacheForTest();
    setCveFetchForTest(null);
  });

  afterEach(() => {
    setCveFetchForTest(null);
    clearCveCacheForTest();
  });

  it('rejects cross-tenant and bogus references on hunt, device-tests, and dynamic-run', async () => {
    const ownerA = await setupUser('dha');
    const ownerB = await setupUser('dhb');

    const devA = (
      await api.post('/v1/devices').set('Authorization', `Bearer ${ownerA.token}`).send({ name: 'Org-A Device', transport: 'usb' }).expect(201)
    ).body;
    const attA = (
      await api
        .post('/v1/attestations')
        .set('Authorization', `Bearer ${ownerA.token}`)
        .send({ deviceId: devA.id, scope: 'firmware-extract,emulate,fuzz', legalBasis: 'owner-lab-test' })
        .expect(201)
    ).body;
    const fwA = (
      await api
        .post(`/v1/firmware?version=1.2.3&deviceId=${encodeURIComponent(devA.id)}`)
        .set('Authorization', `Bearer ${ownerA.token}`)
        .set('x-attestation-id', attA.id)
        .set('Content-Type', 'application/octet-stream')
        .send(Buffer.from('ELF-MOCK org-a firmware image', 'utf8'))
        .expect(201)
    ).body;

    const devB = (
      await api.post('/v1/devices').set('Authorization', `Bearer ${ownerB.token}`).send({ name: 'Org-B Device', transport: 'usb' }).expect(201)
    ).body;
    const attB = (
      await api
        .post('/v1/attestations')
        .set('Authorization', `Bearer ${ownerB.token}`)
        .send({ deviceId: devB.id, scope: 'firmware-extract,emulate,fuzz', legalBasis: 'owner-lab-test' })
        .expect(201)
    ).body;

    const huntForeignDevice = await api
      .post('/v1/ops/zero-day/hunt')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .set('x-attestation-id', attB.id)
      .send({ deviceId: devA.id, persistFindings: false })
      .expect(404);
    expect(huntForeignDevice.body).toEqual({ error: 'device not found in your org' });

    const huntForeignFirmware = await api
      .post('/v1/ops/zero-day/hunt')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .set('x-attestation-id', attB.id)
      .send({ deviceId: devB.id, firmwareId: fwA.id, persistFindings: false })
      .expect(404);
    expect(huntForeignFirmware.body).toEqual({ error: 'firmware not found in your org' });

    const recordForeignDevice = await api
      .post('/v1/ops/device-tests/record')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .send({ deviceId: devA.id, kind: 'attack-sim', name: 'cross tenant', verdict: 'rejected' })
      .expect(404);
    expect(recordForeignDevice.body).toEqual({ error: 'device not found in your org' });

    const recordForeignFirmware = await api
      .post('/v1/ops/device-tests/record')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .send({ deviceId: devB.id, firmwareId: fwA.id, kind: 'attack-sim', name: 'cross tenant fw', verdict: 'rejected' })
      .expect(404);
    expect(recordForeignFirmware.body).toEqual({ error: 'firmware not found in your org' });

    const recordForeignSession = await api
      .post('/v1/ops/device-tests/record')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .send({
        deviceId: devB.id,
        sessionId: 'no-such-emulator-session',
        kind: 'emulator-fuzz',
        name: 'bogus session',
        verdict: 'rejected',
      })
      .expect(404);
    expect(recordForeignSession.body).toEqual({ error: 'emulator session not found in your org' });

    const dynamicForeignDevice = await api
      .post('/v1/ops/attacks/dynamic-run')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .send({ deviceId: devA.id })
      .expect(404);
    expect(dynamicForeignDevice.body).toEqual({ error: 'device not found in your org' });

    const dynamicForeignFirmware = await api
      .post('/v1/ops/attacks/dynamic-run')
      .set('Authorization', `Bearer ${ownerB.token}`)
      .send({ firmwareId: fwA.id })
      .expect(404);
    expect(dynamicForeignFirmware.body).toEqual({ error: 'firmware not found in your org' });
  }, 60000);

  it('labels omitted zero-day hunt inputs as not reported instead of assuming defaults', async () => {
    const owner = await setupUser('dhhunt');
    const dev = (
      await api.post('/v1/devices').set('Authorization', `Bearer ${owner.token}`).send({ name: 'Omitted-Input Device', transport: 'usb' }).expect(201)
    ).body;
    const att = (
      await api
        .post('/v1/attestations')
        .set('Authorization', `Bearer ${owner.token}`)
        .send({ deviceId: dev.id, scope: 'firmware-extract,emulate,fuzz', legalBasis: 'owner-lab-test' })
        .expect(201)
    ).body;

    const omitted = await api
      .post('/v1/ops/zero-day/hunt')
      .set('Authorization', `Bearer ${owner.token}`)
      .set('x-attestation-id', att.id)
      .send({ deviceId: dev.id, persistFindings: false })
      .expect(200);

    expect(omitted.body.candidates.length).toBeGreaterThanOrEqual(1);
    const bus = omitted.body.candidates.find((c: { evidence: string }) => c.evidence.startsWith('Reported inputs: transport=USB'));
    expect(bus).toBeTruthy();
    expect(bus.evidence).toContain('not reported, not assumed: ports, tlsVersion, secureBootEnabled');
    expect(bus.evidence).not.toContain('ports=[');
    expect(bus.evidence).not.toContain('TLS=');
    expect(bus.evidence).not.toContain('secureBoot=');
    expect(
      omitted.body.candidates.some((c: { title: string }) => /legacy TLS|secure boot|Telnet|FTP|Modbus|MQTT/i.test(c.title))
    ).toBe(false);

    const reported = await api
      .post('/v1/ops/zero-day/hunt')
      .set('Authorization', `Bearer ${owner.token}`)
      .set('x-attestation-id', att.id)
      .send({
        deviceId: dev.id,
        openPorts: [23],
        tlsVersion: 'TLSv1.2',
        secureBootEnabled: true,
        persistFindings: false,
      })
      .expect(200);
    const reportedBus = reported.body.candidates.find((c: { evidence: string }) =>
      c.evidence.startsWith('Reported inputs: transport=USB')
    );
    expect(reportedBus).toBeTruthy();
    expect(reportedBus.evidence).toContain('ports=[23]');
    expect(reportedBus.evidence).toContain('TLS=TLSv1.2');
    expect(reportedBus.evidence).toContain('secureBoot=true');
    expect(reportedBus.evidence).not.toContain('not reported');
  }, 60000);

  it('only exposes SIEM live events with an explicit matching orgId', () => {
    expect(siemRecordVisibleToOrg({ orgId: null }, 'org-a')).toBe(false);
    expect(siemRecordVisibleToOrg({ orgId: 'org-b' }, 'org-a')).toBe(false);
    expect(siemRecordVisibleToOrg({ orgId: 'org-a' }, 'org-a')).toBe(true);
  });

  it('does not declare a CVE non-existent when any registry is unreachable or malformed', async () => {
    const partialOutage: typeof fetch = async (input) => {
      const host = hostOf(input);
      if (host === 'services.nvd.nist.gov') return jsonRes({ totalResults: 0, vulnerabilities: [] });
      if (host === 'cveawg.mitre.org') return new Response('missing', { status: 404 });
      if (host === 'cve.circl.lu') return new Response('upstream down', { status: 503 });
      return new Response('unexpected', { status: 500 });
    };

    const indeterminate = await verifyCveOnline('CVE-2098-77777', { fetchFn: partialOutage });
    expect(indeterminate.existsOnInternet).toBeNull();
    expect(indeterminate.source).toBe('offline-fallback');
    expect(indeterminate.offlineReason).toContain('CIRCL HTTP 503');

    // The indeterminate answer must NOT be negative-cached: a later healthy
    // lookup for the same CVE still resolves positively.
    const healthy: typeof fetch = async (input) =>
      jsonRes({
        totalResults: 1,
        vulnerabilities: [
          {
            cve: {
              published: '2026-01-01T00:00:00Z',
              descriptions: [{ lang: 'en', value: 'Recovered advisory after outage.' }],
              metrics: { cvssMetricV31: [{ cvssData: { baseScore: 7.5, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N' } }] },
            },
          },
        ],
      });
    const recovered = await verifyCveOnline('CVE-2098-77777', { fetchFn: healthy });
    expect(recovered.existsOnInternet).toBe(true);
    expect(recovered.source).toBe('nvd-live');

    // Malformed-but-200 NVD payload with 404s elsewhere is also indeterminate.
    const malformed: typeof fetch = async (input) => {
      const host = hostOf(input);
      if (host === 'services.nvd.nist.gov') return jsonRes({ error: 'unexpected shape' });
      return new Response('missing', { status: 404 });
    };
    const malformedRes = await verifyCveOnline('CVE-2098-77778', { fetchFn: malformed });
    expect(malformedRes.existsOnInternet).toBeNull();
    expect(malformedRes.source).toBe('offline-fallback');
  });

  it('consumes refresh tokens and one-time tokens atomically under concurrency', async () => {
    const org = await createOrg(stamp('atomic-org'));
    const user = await createUser({
      orgId: org.id,
      email: `${stamp('atomic')}@t.test`,
      username: stamp('atomic'),
      passwordHash: 'not-a-real-hash',
      role: 'Owner',
    });

    const jti = stamp('refresh');
    await storeRefresh(jti, user.id, Date.now() + 60_000);
    const raced = await Promise.all([consumeRefresh(jti), consumeRefresh(jti)]);
    expect(raced.filter(Boolean)).toHaveLength(1);
    expect(raced.find(Boolean)?.user_id).toBe(user.id);
    expect(await consumeRefresh(jti)).toBeUndefined();

    const expiredJti = stamp('expired');
    await storeRefresh(expiredJti, user.id, Date.now() - 1);
    expect(await consumeRefresh(expiredJti)).toBeUndefined();

    const otKey = stamp('ot');
    const otResults = await Promise.all(
      Array.from({ length: 8 }, () => consumeOneTimeToken(otKey, Date.now() + 60_000))
    );
    expect(otResults.filter(Boolean)).toHaveLength(1);
    expect(await consumeOneTimeToken(otKey, Date.now() + 60_000)).toBe(false);

    // Route-level: two concurrent refreshes with the same refresh cookie may
    // mint at most one token pair; the loser is rejected.
    const username = `rfa_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 6)}`;
    const email = `${username}@t.test`;
    await api
      .post('/v1/auth/signup')
      .send({ orgName: `org-${username}`, username, email, password: TEST_PASSWORD })
      .expect(201);
    const agent = request.agent(app);
    const login = await agent.post('/v1/auth/login').send({ identifier: email, password: TEST_PASSWORD }).expect(200);
    const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
    const verified = await agent.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
    expect(verified.status).toBe(200);
    const cookieHeader = setCookieList(verified)
      .map((c) => c.split(';')[0])
      .filter((c) => c.includes('sf_refresh='))
      .join('; ');
    expect(cookieHeader).toContain('sf_refresh=');

    const [r1, r2] = await Promise.all([
      api.post('/v1/auth/refresh').set('Cookie', cookieHeader),
      api.post('/v1/auth/refresh').set('Cookie', cookieHeader),
    ]);
    expect([r1.status, r2.status].sort()).toEqual([200, 401]);
    const winner = r1.status === 200 ? r1 : r2;
    const loser = r1.status === 200 ? r2 : r1;
    expect(typeof winner.body.accessToken).toBe('string');
    expect(loser.body.error).toMatch(/reuse detected|revoked|Invalid refresh/i);
  }, 60000);

  it('rejects an expired signed SSO RelayState even when never seen before and consumes a fresh one once', async () => {
    const owner = await setupUser('dhsso');
    const prevShared = process.env.SSO_SHARED_SECRET;
    const prevStateSecret = process.env.SSO_STATE_SECRET;
    const shared = 'deep-test-sso-shared-secret';
    const stateSecret = 'deep-test-sso-state-secret';
    process.env.SSO_SHARED_SECRET = shared;
    process.env.SSO_STATE_SECRET = stateSecret;
    try {
      const entityId = process.env.SSO_ENTITY_ID?.trim() || 'sentinelforge-sp';
      const issuedAt = Date.now() - 11 * 60_000;
      const nonce = `${issuedAt}.${'ab'.repeat(16)}`;
      const sig = createHmac('sha256', stateSecret).update(`${nonce}:${entityId}`).digest('hex').slice(0, 32);
      const oldState = `${nonce}.${sig}`;
      const oldAssertion = createHmac('sha256', shared).update(`${owner.email.toLowerCase()}:${oldState}`).digest('hex');
      await api
        .post('/v1/auth/sso/callback')
        .send({ email: owner.email, state: oldState, assertionHmac: oldAssertion })
        .expect(401);

      const fresh = await api.get('/v1/auth/sso/saml').expect(200);
      const freshAssertion = createHmac('sha256', shared)
        .update(`${owner.email.toLowerCase()}:${fresh.body.state}`)
        .digest('hex');
      const ok = await api
        .post('/v1/auth/sso/callback')
        .send({ email: owner.email, state: fresh.body.state, assertionHmac: freshAssertion })
        .expect(200);
      expect(ok.body.success).toBe(true);
      await api
        .post('/v1/auth/sso/callback')
        .send({ email: owner.email, state: fresh.body.state, assertionHmac: freshAssertion })
        .expect(401);
    } finally {
      if (prevShared === undefined) delete process.env.SSO_SHARED_SECRET;
      else process.env.SSO_SHARED_SECRET = prevShared;
      if (prevStateSecret === undefined) delete process.env.SSO_STATE_SECRET;
      else process.env.SSO_STATE_SECRET = prevStateSecret;
    }
  }, 60000);

  it('verifies audit chains beyond 2000 rows and detects tampering across batch boundaries', async () => {
    const rows = sampleChain(2300);
    let calls = 0;
    const fetchBatch = async (afterSeq: number, limit: number) => {
      calls++;
      return rows.filter((r) => r.seq > afterSeq).slice(0, limit);
    };

    const intact = await verifySiemRowBatches(fetchBatch, 1000);
    expect(intact).toEqual({ intact: true, checked: 2300 });
    expect(calls).toBe(3);

    // Tamper with an entry past the old 2000-row cap.
    const tampered = rows.map((r) => ({ ...r }));
    tampered[2099] = { ...tampered[2099], event: 'rewritten-event' };
    const tamperRes = await verifySiemRowBatches(
      async (afterSeq, limit) => tampered.filter((r) => r.seq > afterSeq).slice(0, limit),
      1000
    );
    expect(tamperRes.intact).toBe(false);
    expect(tamperRes.brokenAtSeq).toBe(2100);
    expect(tamperRes.checked).toBe(2100);

    // Self-consistent rewrite of the first row in page 2 (seq 1001) whose
    // prevHash no longer links to the last row of page 1 (seq 1000).
    const relinked = rows.map((r) => ({ ...r }));
    const badPrev = 'f'.repeat(64);
    const row = relinked[1000];
    relinked[1000] = {
      ...row,
      prevHash: badPrev,
      entryHash: hashSiemEntry({
        event: row.event,
        severity: row.severity,
        orgId: row.orgId,
        userId: row.userId,
        targetId: row.targetId,
        ip: row.ip,
        at: row.at,
        prevHash: badPrev,
      }),
    };
    const crossRes = await verifySiemRowBatches(
      async (afterSeq, limit) => relinked.filter((r) => r.seq > afterSeq).slice(0, limit),
      1000
    );
    expect(crossRes.intact).toBe(false);
    expect(crossRes.brokenAtSeq).toBe(1001);
    expect(crossRes.checked).toBe(1001);

    // Sanity: the legacy sha256 helper still produces deterministic hex for
    // the exact bytes used in the chain.
    expect(createHash('sha256').update(rows[0].entryHash).digest('hex')).toHaveLength(64);
  });

  it('returns generic auth and OAuth errors instead of leaking internal messages', async () => {
    const badAuth = await api.get('/v1/auth/me').set('Authorization', 'Bearer not.a.real.token').expect(401);
    expect(badAuth.body).toEqual({ error: 'Unauthorized' });

    const prevGoogle = process.env.GOOGLE_CLIENT_ID;
    process.env.GOOGLE_CLIENT_ID = 'deep-test-client-id.apps.googleusercontent.com';
    try {
      const g = await api
        .post('/v1/auth/oauth/google/token')
        .send({ credential: 'x'.repeat(40) })
        .expect(401);
      expect(g.body).toEqual({ error: 'Google sign-in verification failed' });
    } finally {
      if (prevGoogle === undefined) delete process.env.GOOGLE_CLIENT_ID;
      else process.env.GOOGLE_CLIENT_ID = prevGoogle;
    }
  });
});
