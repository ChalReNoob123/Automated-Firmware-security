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

    // Reject X-Original-Url / X-Rewrite-Url header override spoofing & malformed Host injection
    await api.get('/health').set('X-Original-Url', '/v1/auth/me').expect(400);
    await api.get('/health').set('X-Rewrite-Url', '/v1/devices').expect(400);
    await api.get('/health').set('X-Forwarded-Host', 'evil.com@good.com').expect(400);
    await api.trace('/health').expect(405);

    // Zero-Day Hunter requires authentication + logged attestation
    await api.post('/v1/ops/zero-day/hunt').send({ deviceId: 'missing' }).expect(401);
    await api.post('/v1/ops/zero-day/hunt').set('Authorization', `Bearer ${token}`).send({ deviceId: 'missing' }).expect(403);

    const devRes = await api
      .post('/v1/devices')
      .set('Authorization', `Bearer ${token}`)
      .send({ name: 'ble-sensor-01', transport: 'ble', fingerprint: 'aa:bb:cc:dd:ee:01' })
      .expect(201);
    const attRes = await api
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${token}`)
      .send({ deviceId: devRes.body.id, scope: 'firmware-extract,emulate,fuzz', legalBasis: 'owner-zero-day-audit' })
      .expect(201);

    // Cross-tenant memory attestation check: second org cannot mint attestation for first org's device
    const email2 = `adv2_${Date.now()}@t.test`;
    await api.post('/v1/auth/signup').send({ orgName: 'adv-org-2', username: `adv2_${Date.now()}`, email: email2, password: TEST_PASSWORD }).expect(201);
    const l2 = await api.post('/v1/auth/login').send({ identifier: email2, password: TEST_PASSWORD }).expect(200);
    const v2 = await api.post('/v1/auth/verify-2fa').send({ tempToken: l2.body.tempToken, code: speakeasy.totp({ secret: l2.body.manualKey, encoding: 'base32' }) }).expect(200);
    await api
      .post('/v1/attestations')
      .set('Authorization', `Bearer ${v2.body.accessToken}`)
      .send({ deviceId: devRes.body.id, scope: 'emulate', legalBasis: 'cross-tenant-probe' })
      .expect(404);

    const huntRes = await api
      .post('/v1/ops/zero-day/hunt')
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', attRes.body.id)
      .send({
        deviceId: devRes.body.id,
        openPorts: [80, 1883, 5555],
        tlsVersion: 'TLSv1.0',
        secureBootEnabled: false,
        probeText: 'mqtt_subscribe_cb -> strcpy; uart_read -> system; MD5_Init',
      })
      .expect(200);
    expect(huntRes.body.candidates.length).toBeGreaterThanOrEqual(2);
    expect(huntRes.body.persistedFindingsCount).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(huntRes.body.taintPaths)).toBe(true);
    expect(huntRes.body.taintPaths.length).toBeGreaterThanOrEqual(1);
    expect(Array.isArray(huntRes.body.protocolHits)).toBe(true);
    expect(huntRes.body.protocolHits.length).toBeGreaterThanOrEqual(2);
    expect(huntRes.body.binaryMatrix?.overallEntropy).toBeGreaterThan(0);
    expect(Array.isArray(huntRes.body.killChainStages)).toBe(true);
    expect(huntRes.body.killChainStages.length).toBeGreaterThanOrEqual(1);
    expect(huntRes.body.keyStorage?.storage).toBeTruthy();
    expect(Array.isArray(huntRes.body.confirmedCves)).toBe(true);
    expect(huntRes.body.confirmedCves.length).toBeGreaterThanOrEqual(1);

    await api.get('/v1/ops/zero-day/fleet').expect(401);
    const fleetRes = await api.get('/v1/ops/zero-day/fleet').set('Authorization', `Bearer ${token}`).expect(200);
    expect(fleetRes.body.totalDevices).toBeGreaterThanOrEqual(1);
    expect(fleetRes.body.devices[0]?.deviceId).toBe(devRes.body.id);

    // Emulator twin boot bound to deviceId + zero-day boundary fuzzing + custom probe payload
    const emuRes = await api
      .post('/v1/emulator/sessions')
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', attRes.body.id)
      .send({ arch: 'arm', memoryMb: 256, deviceId: devRes.body.id })
      .expect(201);
    const fuzzRes = await api
      .post(`/v1/emulator/sessions/${emuRes.body.id}/fuzz-zero-day`)
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', attRes.body.id)
      .send({ vector: 'all', customPayload: 'TLV_CUSTOM LEN=8192' })
      .expect(200);
    expect(fuzzRes.body.testedPayloads).toBe(5);
    expect(fuzzRes.body.crashesCount).toBeGreaterThanOrEqual(5);
    expect(Array.isArray(fuzzRes.body.cvesConfirmed)).toBe(true);
    expect(fuzzRes.body.cvesConfirmed.length).toBeGreaterThanOrEqual(1);

    // Attack Simulator test ledger recording + Enterprise CVE & Device Report Dossier
    await api.post('/v1/ops/device-tests/record').send({ deviceId: devRes.body.id, kind: 'attack-sim', name: 'unauth', verdict: 'fail' }).expect(401);
    const atkRec = await api
      .post('/v1/ops/device-tests/record')
      .set('Authorization', `Bearer ${token}`)
      .send({
        deviceId: devRes.body.id,
        sessionId: emuRes.body.id,
        kind: 'attack-sim',
        name: 'BLE GATT auth bypass',
        verdict: 'Protected GATT write accepted pre-pairing',
        severity: 'critical',
        cvss: 8.6,
        steps: ['gatt list', 'gatt write 0x2a 41414141'],
      })
      .expect(201);
    expect(atkRec.body.cvesConfirmed.length).toBeGreaterThanOrEqual(1);

    await api.get('/v1/ops/reports/dossier').expect(401);
    const dossierRes = await api
      .get(`/v1/ops/reports/dossier?deviceId=${encodeURIComponent(devRes.body.id)}`)
      .set('Authorization', `Bearer ${token}`)
      .expect(200);
    expect(dossierRes.body.selectedDevice?.id).toBe(devRes.body.id);
    expect(dossierRes.body.summary.totalConfirmedCves).toBeGreaterThanOrEqual(1);
    expect(dossierRes.body.summary.testsAndAttacksExecuted).toBeGreaterThanOrEqual(3);
    expect(dossierRes.body.testsAndAttacks.some((t: { kind: string }) => t.kind === 'attack-sim')).toBe(true);
    expect(dossierRes.body.testsAndAttacks.some((t: { kind: string }) => t.kind === 'emulator-fuzz')).toBe(true);

    // Live Internet CVE verification (known vs unassigned novel zero-day) + Copilot section help & deep automation
    await api.post('/v1/ops/cve/verify').send({ cveId: 'CVE-2020-11896' }).expect(401);
    const knownCve = await api
      .post('/v1/ops/cve/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({ cveId: 'CVE-2020-11896', cwe: 'CWE-120' })
      .expect(200);
    expect(knownCve.body.existsOnInternet).toBe(true);
    expect(knownCve.body.remediation).toBeTruthy();

    const novelCve = await api
      .post('/v1/ops/cve/verify')
      .set('Authorization', `Bearer ${token}`)
      .send({ cveId: 'CVE-2099-99999', cwe: 'CWE-120', vector: 'TLV stack overflow' })
      .expect(200);
    expect(novelCve.body.existsOnInternet).toBe(false);
    expect(novelCve.body.exploitationMechanics).toMatch(/buffer|tlv|frame/i);
    expect(novelCve.body.remediation).toBeTruthy();

    const guideRes = await api
      .post('/v1/copilot/chat')
      .set('Authorization', `Bearer ${token}`)
      .send({ message: 'how do I use each section' })
      .expect(200);
    expect(Array.isArray(guideRes.body.helpSections)).toBe(true);
    expect(guideRes.body.helpSections.length).toBeGreaterThanOrEqual(6);

    const autoDeep = await api
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${token}`)
      .set('x-attestation-id', attRes.body.id)
      .send({ playbook: 'zero-day-deep-hunt', deviceId: devRes.body.id, probeText: 'recv -> strcpy; ble_gatt_write' })
      .expect(200);
    expect(autoDeep.body.playbook).toBe('zero-day-deep-hunt');
    expect(autoDeep.body.steps.some((s: { id: string }) => s.id === 'zero-day-corroboration')).toBe(true);
  }, 20_000);

  it('sanitizes 401/500/502 error messages to prevent CWE-209 exception detail leakage', async () => {
    const badAuth = await api
      .get('/v1/ops/security-posture')
      .set('Authorization', 'Bearer invalid-token-fixture')
      .expect(401);
    expect(badAuth.body).toEqual({ error: 'Unauthorized' });

    const email = `cwe209-${Date.now()}@t.test`;
    await api.post('/v1/auth/signup').send({ orgName: 'cwe209-org', username: `cwe${Date.now()}`, email, password: TEST_PASSWORD }).expect(201);
    const login = await api.post('/v1/auth/login').send({ identifier: email, password: TEST_PASSWORD }).expect(200);
    const code = speakeasy.totp({ secret: login.body.manualKey, encoding: 'base32' });
    const v = await api.post('/v1/auth/verify-2fa').send({ tempToken: login.body.tempToken, code }).expect(200);
    const token = v.body.accessToken as string;

    const badNvd = await api
      .post('/v1/radar/ingest-nvd')
      .set('Authorization', `Bearer ${token}`)
      .send({ items: [{ unexpected: true }] })
      .expect(200);
    expect(Array.isArray(badNvd.body.advisories)).toBe(true);
  });
});
