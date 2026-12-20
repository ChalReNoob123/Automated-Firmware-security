process.env.JWT_SECRET = process.env.JWT_SECRET || '0'.repeat(64);
process.env.REFRESH_COOKIE_SECRET = process.env.REFRESH_COOKIE_SECRET || '1'.repeat(64);
process.env.CSRF_SECRET = process.env.CSRF_SECRET || '2'.repeat(64);
process.env.ALLOWED_ORIGINS = 'http://localhost:3005';

import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../src/app.js';
import { buildDynamicAttackCatalog, executeDynamicAttackRun } from '../src/services/dynamicAttackEngine.js';
import { computeDynamicPosture } from '../src/services/dynamicPostureEngine.js';
import { createDevice, createOrg } from '../src/store.js';

describe('Dynamic Attack Engine, Posture Advisor & Ops Routes', () => {
  it('synthesizes and executes live dynamic attack vectors from backend worker modules', async () => {
    const catalog = await buildDynamicAttackCatalog('test-org-dyn');
    expect(catalog.vectors.length).toBeGreaterThanOrEqual(1);
    expect(catalog.vectors[0].cwe).toMatch(/^CWE-\d+$/);

    const run = await executeDynamicAttackRun('test-org-dyn', {
      openPorts: [23, 1883],
      tlsVersion: 'TLSv1.0',
      secureBootEnabled: false,
      protocol: 'mqtt',
    });
    expect(run.mode).toBe('dynamic-backend-worker');
    expect(run.results.length).toBeGreaterThanOrEqual(1);
    expect(run.results[0].empiricalSteps.length).toBeGreaterThanOrEqual(3);
    expect(run.summary.vulnerableCount).toBeGreaterThanOrEqual(1);

    const posture = await computeDynamicPosture('test-org-dyn');
    expect(posture.readinessScore).toBeGreaterThanOrEqual(15);
    expect(posture.recommendations.length).toBeGreaterThanOrEqual(1);
  });

  it('derives deterministic, real class precedents per IoT device without synthesizing CVEs', async () => {
    const org = await createOrg(`dyn-identity-${Date.now()}`);
    const ble = await createDevice({ orgId: org.id, name: 'Living-Room BLE Thermostat', transport: 'ble', fingerprint: 'aa:01' });
    const wifi = await createDevice({ orgId: org.id, name: 'Utility Wi-Fi Energy Meter', transport: 'wifi', fingerprint: 'bb:02' });
    const swd = await createDevice({ orgId: org.id, name: 'Pump SWD Controller', transport: 'swd', fingerprint: 'cc:03' });

    const catalog = await buildDynamicAttackCatalog(org.id);
    expect(catalog.methodology).toMatch(/no synthesized CVE/i);
    const deviceVectors = catalog.vectors.filter((v) => v.source === 'dynamic-device');
    expect(deviceVectors).toHaveLength(3);

    const forDevice = (id: string) => deviceVectors.find((v) => v.targetId === id)!;
    const vBle = forDevice(ble.id);
    const vWifi = forDevice(wifi.id);
    const vSwd = forDevice(swd.id);

    // Every target gets its own vector id, and every vector is labeled as a
    // class-level estimate citing a real public precedent CWE/CVE.
    expect(new Set(deviceVectors.map((v) => v.id)).size).toBe(deviceVectors.length);
    const realPrecedents = new Set([
      'CVE-2019-16336',
      'CVE-2019-13103',
      'CVE-2021-34432',
      'CVE-2020-11896',
      'CVE-2021-31571',
      'CVE-2021-31572',
      'CVE-2021-31920',
      'CVE-2022-3602',
      'CVE-2018-1002105',
      'CVE-2020-12844',
      'CVE-2022-27943',
    ]);
    for (const v of deviceVectors) {
      expect(v.cvssBasis).toBe('class-estimate');
      expect(v.cwe).toMatch(/^CWE-\d+$/);
      expect(realPrecedents.has(v.cvePrecedent)).toBe(true);
      expect(v.zeroDayClass).toBe(false);
      expect(v.rationale).toMatch(/not proof this target is vulnerable/i);
      expect(v.cvss).toBeGreaterThanOrEqual(7);
      expect(v.cvss).toBeLessThanOrEqual(9.2);
    }

    // Transport classes select their own real CWE families.
    expect(['CWE-287', 'CWE-290', 'CWE-294', 'CWE-323', 'CWE-330', 'CWE-345']).toContain(vBle.cwe);
    expect(['CWE-287', 'CWE-290', 'CWE-294', 'CWE-323', 'CWE-330', 'CWE-345']).toContain(vWifi.cwe);
    expect(['CWE-1258', 'CWE-306', 'CWE-200', 'CWE-226', 'CWE-693']).toContain(vSwd.cwe);
    expect(vSwd.cvss).toBeGreaterThanOrEqual(7.5);

    // Running the same catalog again is deterministic for the same inventory.
    const again = await buildDynamicAttackCatalog(org.id);
    const againVectors = again.vectors.filter((v) => v.source === 'dynamic-device');
    expect(againVectors.map((v) => [v.targetId, v.cvePrecedent, v.cwe, v.cvss])).toEqual(
      deviceVectors.map((v) => [v.targetId, v.cvePrecedent, v.cwe, v.cvss]),
    );
  });

  it('reports dynamic execution as evidence-based and never claims a fabricated zero-day', async () => {
    const run = await executeDynamicAttackRun('test-org-dyn-offline', { protocol: 'ble' });
    expect(run.results.length).toBeGreaterThanOrEqual(1);
    for (const r of run.results) {
      expect(r.cvssBasis).toBe('class-estimate');
      expect(r.cveVerification[0].confirmedZeroDay).toBe(false);
      expect(r.empiricalSteps.some((s) => s.includes('basis=class-estimate'))).toBe(true);
      expect(r.empiricalSteps.some((s) => s.includes('[endpoint-audit]') && s.includes('failedChecks='))).toBe(true);
      expect(r.empiricalSteps.some((s) => s.includes('[protocol-fuzz]'))).toBe(true);
    }
  });

  it('requires authentication for dynamic attack and posture advisor endpoints', async () => {
    const unauthCat = await request(app).get('/v1/ops/attacks/dynamic-catalog');
    expect(unauthCat.status).toBe(401);

    const unauthRun = await request(app).post('/v1/ops/attacks/dynamic-run').send({});
    expect(unauthRun.status).toBe(401);

    const unauthPosture = await request(app).get('/v1/ops/posture/live-recommendations');
    expect(unauthPosture.status).toBe(401);
  });
});
