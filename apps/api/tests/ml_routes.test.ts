import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { app } from '../src/app.js';
import { signAccess } from '../src/auth.js';
import { createOrg } from '../src/store.js';

import { emitMlAlertFromReport, getOrgMlAlerts } from '../src/services/mlAlertService.js';
import { predictFirmwareVulnerability } from '@sentinelforge/workers';

function authHeader(role: 'Owner' | 'Admin' | 'Analyst' | 'Viewer' | 'Auditor', orgId: string): string {
  const { token } = signAccess({
    id: `ml-test-${role.toLowerCase()}`,
    orgId,
    role,
  });
  return `Bearer ${token}`;
}

describe('/v1/ml/* Real-Time ML Vulnerability Detection Routes', () => {
  it('streams pipeline-emitted ML alerts into org-scoped alert feed', async () => {
    const orgP = await createOrg('ml-pipeline-wire-org');
    const analystP = authHeader('Analyst', orgP.id);
    const report = predictFirmwareVulnerability({
      text: 'strcpy(dst, req); sprintf(cmd, "%s", user); system(cmd);',
    });
    const emitted = emitMlAlertFromReport({
      orgId: orgP.id,
      sourceLabel: 'upload:router-v3.2',
      firmwareId: 'fw-pipe-01',
      report,
    });
    expect(getOrgMlAlerts(orgP.id, 10)[0]?.id).toBe(emitted.id);

    const res = await request(app).get('/v1/ml/alerts').set('Authorization', analystP);
    expect(res.status).toBe(200);
    expect(res.body.alerts.some((a: { sourceLabel: string }) => a.sourceLabel === 'upload:router-v3.2')).toBe(true);
  });

  it('serves public model card and protects predict/alerts with auth + scan:run RBAC', async () => {
    const info = await request(app).get('/v1/ml/model-info');
    expect(info.status).toBe(200);
    expect(info.body.modelId).toBe('sf-fw-vuln-ensemble-v1');
    expect(info.body.featureNames).toHaveLength(24);
    expect(info.body.runtime.executionMode).toBe('pure-typescript-in-process');

    // Unauthenticated rejected
    expect((await request(app).post('/v1/ml/predict').send({ text: 'strcpy(a,b);' })).status).toBe(401);
    expect((await request(app).get('/v1/ml/alerts')).status).toBe(401);

    const orgA = await createOrg('ml-org-a');
    const orgB = await createOrg('ml-org-b');
    const viewerA = authHeader('Viewer', orgA.id);
    const analystA = authHeader('Analyst', orgA.id);
    const analystB = authHeader('Analyst', orgB.id);

    // Viewer cannot run predict (scan:run)
    expect(
      (await request(app).post('/v1/ml/predict').set('Authorization', viewerA).send({ text: 'system(cmd);' })).status,
    ).toBe(403);

    // Empty body rejected with 400
    expect((await request(app).post('/v1/ml/predict').set('Authorization', analystA).send({})).status).toBe(400);

    // Analyst runs real-time inference
    const pred = await request(app)
      .post('/v1/ml/predict')
      .set('Authorization', analystA)
      .send({
        sourceLabel: 'gateway-httpd-v2',
        text: 'strcpy(buf, req); system(cmd); popen(arg, "r"); malloc(n * sz); telnetd;',
      });
    expect(pred.status).toBe(200);
    expect(pred.body.report.riskScore).toBeGreaterThan(60);
    expect(pred.body.alert.sourceLabel).toBe('gateway-httpd-v2');
    expect(pred.body.report.attributions.length).toBeGreaterThan(0);

    // Org A sees its alert
    const alertsA = await request(app).get('/v1/ml/alerts').set('Authorization', analystA);
    expect(alertsA.status).toBe(200);
    expect(alertsA.body.alerts.length).toBeGreaterThanOrEqual(1);
    expect(alertsA.body.summary.total).toBeGreaterThanOrEqual(1);
    expect(alertsA.body.trend.length).toBeGreaterThanOrEqual(1);

    // Org B is strictly isolated from Org A alerts
    const alertsB = await request(app).get('/v1/ml/alerts').set('Authorization', analystB);
    expect(alertsB.status).toBe(200);
    expect(alertsB.body.alerts.some((a: { id: string }) => a.id === pred.body.alert.id)).toBe(false);
  });
});
