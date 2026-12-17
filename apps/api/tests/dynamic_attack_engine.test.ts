process.env.JWT_SECRET = process.env.JWT_SECRET || '0'.repeat(64);
process.env.REFRESH_COOKIE_SECRET = process.env.REFRESH_COOKIE_SECRET || '1'.repeat(64);
process.env.CSRF_SECRET = process.env.CSRF_SECRET || '2'.repeat(64);
process.env.ALLOWED_ORIGINS = 'http://localhost:3005';

import { describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../src/app.js';
import { buildDynamicAttackCatalog, executeDynamicAttackRun } from '../src/services/dynamicAttackEngine.js';
import { computeDynamicPosture } from '../src/services/dynamicPostureEngine.js';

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

  it('requires authentication for dynamic attack and posture advisor endpoints', async () => {
    const unauthCat = await request(app).get('/v1/ops/attacks/dynamic-catalog');
    expect(unauthCat.status).toBe(401);

    const unauthRun = await request(app).post('/v1/ops/attacks/dynamic-run').send({});
    expect(unauthRun.status).toBe(401);

    const unauthPosture = await request(app).get('/v1/ops/posture/live-recommendations');
    expect(unauthPosture.status).toBe(401);
  });
});
