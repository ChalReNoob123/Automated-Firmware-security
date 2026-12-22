import { describe, expect, it } from 'vitest';
import request from 'supertest';
import speakeasy from 'speakeasy';
import { app } from '../src/app.js';
import { correlateCveSignals } from '../src/services/deviceAssurance.js';
import { confidenceOf } from '@sentinelforge/workers';
import { TEST_PASSWORD } from './testCredentials.js';

const api = request(app);

async function createOrgSession(prefix: string): Promise<{ token: string; orgId: string }> {
  const stamp = `${Date.now()}_${Math.random().toString(36).slice(2, 7)}`;
  const email = `${prefix}_${stamp}@t.test`;
  await api
    .post('/v1/auth/signup')
    .send({ orgName: `${prefix}-org-${stamp}`, username: `${prefix}_${stamp}`, email, password: TEST_PASSWORD })
    .expect(201);
  const login = await api.post('/v1/auth/login').send({ identifier: email, password: TEST_PASSWORD }).expect(200);
  const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
  const verified = await api.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
  const me = await api.get('/v1/auth/me').set('Authorization', `Bearer ${verified.body.accessToken}`).expect(200);
  return { token: verified.body.accessToken as string, orgId: me.body.orgId as string };
}

describe('Honesty labels: verified advisories, class precedents, and estimate bases', () => {
  it('maps SBOM banners to real, corrected NVD advisories with published CVSS only', () => {
    const res = correlateCveSignals({
      sbomText:
        'OpenSSL 3.0.7 BusyBox v1.35.0 dnsmasq-2.82 curl/8.3.0 dropbear_2018.76 mbedTLS 2.23.0 mosquitto 1.5.5',
    });
    const byId = new Map(res.map((c) => [c.cveId, c]));

    const expected: Record<string, { cvss: number; version: '3.1' | '2.0' }> = {
      'CVE-2023-0286': { cvss: 7.4, version: '3.1' },
      'CVE-2022-28391': { cvss: 8.8, version: '3.1' },
      'CVE-2020-25684': { cvss: 3.7, version: '3.1' },
      'CVE-2023-38545': { cvss: 8.8, version: '3.1' },
      'CVE-2018-15599': { cvss: 5.0, version: '2.0' },
      'CVE-2020-16150': { cvss: 5.5, version: '3.1' },
      'CVE-2018-12546': { cvss: 6.5, version: '3.1' },
    };

    for (const [cveId, want] of Object.entries(expected)) {
      const hit = byId.get(cveId);
      expect(hit, `${cveId} should be correlated from the SBOM banner`).toBeTruthy();
      expect(hit?.matchKind).toBe('sbom-direct');
      expect(hit?.confirmedZeroDay).toBe(false);
      expect(hit?.zeroDayClassCandidate).toBeUndefined();
      expect(hit?.cvss).toBe(want.cvss);
      expect(hit?.cvssBasis).toBe('published-nvd');
      expect(hit?.cvssVersion).toBe(want.version);
    }

    // Mislabeled advisories from the old table must not come back.
    for (const wrong of ['CVE-2023-44487', 'CVE-2023-28484', 'CVE-2023-28321', 'CVE-2021-41099']) {
      expect(byId.has(wrong), `${wrong} is not an advisory for the matched components`).toBe(false);
    }
  });

  it('does not match components already at or past the fixed boundary', () => {
    const res = correlateCveSignals({
      sbomText: 'OpenSSL 3.0.8 BusyBox v1.35.1 dnsmasq-2.83 curl/8.4.0 dropbear_2018.77 mbedTLS 2.24.0 mosquitto 1.5.6',
    });
    for (const cveId of [
      'CVE-2023-0286',
      'CVE-2022-28391',
      'CVE-2020-25684',
      'CVE-2023-38545',
      'CVE-2018-15599',
      'CVE-2020-16150',
      'CVE-2018-12546',
    ]) {
      expect(res.some((c) => c.cveId === cveId), `${cveId} must not match fixed versions`).toBe(false);
    }
  });

  it('labels CWE signal precedents as class estimates, never confirmed zero-days', () => {
    const res = correlateCveSignals({ signalsText: 'oversized TLV frame -> strcpy stack overflow' });
    const stack = res.find((c) => c.cveId === 'CVE-2020-11896');
    expect(stack).toBeTruthy();
    expect(stack?.matchKind).toBe('cwe-precedent');
    expect(stack?.confirmedZeroDay).toBe(false);
    expect(stack?.zeroDayClassCandidate).toBe(true);
    expect(stack?.cvssBasis).toBe('class-estimate');
    expect(stack?.verificationTest).toMatch(/^Class precedent match/);
    expect(stack?.summary).toMatch(/class reference only/i);
    expect(stack?.summary).toMatch(/does not confirm/i);
  });

  it('never invents EPSS or measured CVSS for zero-day hunt candidates, and persists honest findings', async () => {
    const { token } = await createOrgSession('honest');

    const dev = await api
      .post('/v1/devices')
      .set('Authorization', `Bearer ${token}`)
      .send({ name: 'honesty-gateway', transport: 'wifi', fingerprint: 'aa:bb:cc:dd:ee:99' })
      .expect(201);
    const att = await api
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${token}`)
      .send({ deviceId: dev.body.id, scope: 'firmware-extract,emulate,fuzz', legalBasis: 'owner-honesty-audit' })
      .expect(201);

    const hunt = await api
      .post('/v1/ops/zero-day/hunt')
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', att.body.id)
      .send({
        deviceId: dev.body.id,
        openPorts: [1883, 5555],
        tlsVersion: 'TLSv1.0',
        secureBootEnabled: false,
        probeText: 'mqtt_subscribe_cb -> strcpy; uart_read -> system; MD5_Init; OpenSSL 3.0.7 curl/8.3.0',
      })
      .expect(200);

    expect(hunt.body.disclaimer).toMatch(/not confirmed vulnerabilities/i);
    expect(hunt.body.scoringModel?.confidence).toMatch(/workers confidenceOf/i);
    expect(hunt.body.scoringModel?.epss).toMatch(/Null for unnamed candidates/i);
    expect(hunt.body.candidates.length).toBeGreaterThanOrEqual(2);
    expect(hunt.body.killChainStages.length).toBeGreaterThanOrEqual(1);
    expect(hunt.body.persistedFindingsCount).toBeGreaterThanOrEqual(1);

    const estimates: Record<string, number> = { critical: 9.1, high: 7.4, medium: 5.3 };
    for (const c of hunt.body.candidates) {
      expect(c.epss).toBeNull();
      expect(c.cvssBasis).toBe('severity-class-estimate');
      expect(c.cvssV4).toBe(estimates[c.severity as string]);
      expect(c.epssNote).toMatch(/EPSS is published for catalogued CVEs only/i);
      expect(c.confidence).toBe(confidenceOf(c.engines));
    }
    for (const stage of hunt.body.killChainStages) {
      expect(stage.cvssBasis).toBe('severity-class-estimate');
    }
    // Single-source config checks must remain Unconfirmed under the consensus rule.
    for (const c of hunt.body.candidates.filter((x: { engines: string[] }) => x.engines.length === 1)) {
      expect(c.confidence).toBe('Unconfirmed');
    }
    expect(hunt.body.candidates.some((c: { confidence: string }) => c.confidence === 'Confirmed')).toBe(true);

    expect(hunt.body.confirmedCves.length).toBeGreaterThanOrEqual(1);
    for (const c of hunt.body.confirmedCves) {
      expect(c.confirmedZeroDay).toBe(false);
    }
    const direct = hunt.body.confirmedCves.filter((c: { matchKind: string }) => c.matchKind === 'sbom-direct');
    const precedent = hunt.body.confirmedCves.filter((c: { matchKind: string }) => c.matchKind === 'cwe-precedent');
    expect(direct.length).toBeGreaterThanOrEqual(2);
    expect(precedent.length).toBeGreaterThanOrEqual(1);
    for (const c of direct) {
      const expectedScore = c.cveId === 'CVE-2023-38545' ? 8.8 : c.cveId === 'CVE-2023-0286' ? 7.4 : null;
      expect(expectedScore, `unexpected direct SBOM CVE ${c.cveId}`).not.toBeNull();
      expect(c.cvss).toBe(expectedScore);
      expect(c.cvssBasis).toBe('published-nvd');
    }
    for (const c of precedent) {
      expect(c.cvssBasis).toBe('class-estimate');
      expect(c.zeroDayClassCandidate).toBe(true);
    }

    const dossier = await api
      .get(`/v1/ops/reports/dossier?deviceId=${encodeURIComponent(dev.body.id)}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(dossier.body.summary.confirmedZeroDays).toBe(0);
    expect(dossier.body.summary.confirmedFindings).toBeGreaterThanOrEqual(1);
    expect(dossier.body.summary.zeroDayClassCandidates).toBeGreaterThanOrEqual(1);
    expect(dossier.body.summary.totalConfirmedCves).toBe(dossier.body.confirmedCves.length);
    for (const c of dossier.body.confirmedCves) {
      expect(c.confirmedZeroDay).toBe(false);
    }
    for (const f of dossier.body.findings) {
      expect(f.epss ?? null).toBeNull();
      expect(String(f.why_flagged ?? '')).toMatch(/severity-class estimate|Remediation/i);
    }

    const huntEvent = dossier.body.testsAndAttacks.find((t: { kind: string }) => t.kind === 'zero-day-hunt');
    expect(huntEvent).toBeTruthy();
    expect(huntEvent.verdict).toMatch(/CVE class reference/);
    expect(huntEvent.metrics.riskScoreBasis).toBe('heuristic-composite');
    expect(huntEvent.metrics.epssBasis).toBe('not-applicable-no-cve');
    expect(huntEvent.metrics.confidenceBasis).toBe('workers-consensus-confidenceOf');
    expect(huntEvent.metrics.cvssBasis).toBeTruthy();
    expect(huntEvent.cvss).toBeGreaterThan(0);

    const fleet = await api
      .get('/v1/ops/zero-day/fleet')
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(fleet.body.devices[0]?.attackSurfaceScoreBasis).toBe('heuristic-composite');
  }, 30_000);

  it('records zero CVSS (basis none) when no published or precedent CVE matches', async () => {
    const { token } = await createOrgSession('zerocvss');
    const dev = await api
      .post('/v1/devices')
      .set('Authorization', `Bearer ${token}`)
      .send({ name: 'quiet-sensor', transport: 'usb', fingerprint: 'aa:bb:cc:dd:ee:77' })
      .expect(201);
    const att = await api
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${token}`)
      .send({ deviceId: dev.body.id, scope: 'emulate', legalBasis: 'owner-baseline-audit' })
      .expect(201);

    // Hardened endpoint -> every check passes -> no failed-check signals to correlate.
    const pentest = await api
      .post('/v1/ops/pentest/run')
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', att.body.id)
      .send({
        deviceId: dev.body.id,
        openPorts: [8883],
        tlsVersion: 'TLSv1.3',
        secureBootEnabled: true,
      })
      .expect(200);
    expect(pentest.body.overallPosture).toBe('hardened');
    expect(pentest.body.confirmedCves).toEqual([]);

    // Device-test record omits cvss -> schema default must be 0, not a fabricated 7.5.
    const recorded = await api
      .post('/v1/ops/device-tests/record')
      .set('Authorization', `Bearer ${token}`)
      .send({
        deviceId: dev.body.id,
        kind: 'device-lab',
        name: 'Manual bench sweep',
        verdict: 'Fixture behaved as specified',
        severity: 'info',
        steps: [],
      })
      .expect(201);
    expect(recorded.body.cvss).toBe(0);
    expect(recorded.body.cvesConfirmed).toEqual([]);

    const dossier = await api
      .get(`/v1/ops/reports/dossier?deviceId=${encodeURIComponent(dev.body.id)}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    const pentestEvent = dossier.body.testsAndAttacks.find((t: { kind: string }) => t.kind === 'endpoint-audit');
    expect(pentestEvent).toBeTruthy();
    expect(pentestEvent.cvss).toBe(0);
    expect(pentestEvent.cvesConfirmed).toEqual([]);
    expect(pentestEvent.metrics.cvssBasis).toBe('none');
    const labEvent = dossier.body.testsAndAttacks.find((t: { kind: string }) => t.kind === 'device-lab');
    expect(labEvent).toBeTruthy();
    expect(labEvent.cvss).toBe(0);
  }, 30_000);
});
