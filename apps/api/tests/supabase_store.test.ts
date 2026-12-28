import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { app } from '../src/app.js';
import { signAccess } from '../src/auth.js';
import { createOrg } from '../src/store.js';

function authHeader(role: 'Owner' | 'Admin' | 'Analyst' | 'Viewer' | 'Auditor', orgId: string): string {
  const { token } = signAccess({
    id: `sb-test-${role.toLowerCase()}`,
    orgId,
    role,
  });
  return `Bearer ${token}`;
}

describe('/v1/reports-store Supabase / Postgres Report Persistence API', () => {
  it('exposes safe status endpoint without secrets and enforces RBAC + org isolation', async () => {
    const status = await request(app).get('/v1/reports-store/status');
    expect(status.status).toBe(200);
    expect(['supabase-rest', 'postgres', 'memory']).toContain(status.body.backend);
    expect(status.body.supabaseKey).toBeUndefined();
    expect(status.body.serviceRoleKey).toBeUndefined();
    expect(JSON.stringify(status.body)).not.toMatch(/eyJ[A-Za-z0-9_-]{8,}|sb_secret_/i);

    // Unauthenticated rejected
    expect((await request(app).get('/v1/reports-store')).status).toBe(401);
    expect((await request(app).post('/v1/reports-store').send({ title: 'Unauth' })).status).toBe(401);

    const orgA = await createOrg('sb-org-a');
    const orgB = await createOrg('sb-org-b');
    const viewerA = authHeader('Viewer', orgA.id);
    const adminA = authHeader('Admin', orgA.id);
    const adminB = authHeader('Admin', orgB.id);

    // Viewer cannot create or delete archived reports
    expect(
      (await request(app).post('/v1/reports-store').set('Authorization', viewerA).send({ title: 'Denied Report' })).status,
    ).toBe(403);

    // Admin A saves a report snapshot
    const created = await request(app)
      .post('/v1/reports-store')
      .set('Authorization', adminA)
      .send({
        reportKind: 'executive-dossier',
        title: 'Gateway v3.4 Security Dossier',
        severity: 'high',
        riskScore: 78.5,
        findingsCount: 4,
        cvesCount: 2,
        provenance: 'engine-corroborated',
        summary: 'Verified static + symbolic + ML report snapshot.',
        payload: { engineCount: 3, verified: true },
      });
    expect(created.status).toBe(201);
    expect(created.body.report.sha256Digest).toMatch(/^[0-9a-f]{64}$/);
    const reportId = created.body.report.id as string;

    // Org A reads list + analytics
    const listA = await request(app).get('/v1/reports-store').set('Authorization', adminA);
    expect(listA.status).toBe(200);
    expect(listA.body.reports.some((r: { id: string }) => r.id === reportId)).toBe(true);
    expect(listA.body.analytics.totalReports).toBeGreaterThanOrEqual(1);
    expect(listA.body.analytics.bySeverity.high).toBeGreaterThanOrEqual(1);

    // Org B is strictly isolated (cannot list, fetch, or delete Org A's report)
    const listB = await request(app).get('/v1/reports-store').set('Authorization', adminB);
    expect(listB.status).toBe(200);
    expect(listB.body.reports.some((r: { id: string }) => r.id === reportId)).toBe(false);
    expect((await request(app).get(`/v1/reports-store/${reportId}`).set('Authorization', adminB)).status).toBe(404);
    expect((await request(app).delete(`/v1/reports-store/${reportId}`).set('Authorization', adminB)).status).toBe(404);

    // Viewer A cannot delete; Admin A deletes cleanly
    expect((await request(app).delete(`/v1/reports-store/${reportId}`).set('Authorization', viewerA)).status).toBe(403);
    const del = await request(app).delete(`/v1/reports-store/${reportId}`).set('Authorization', adminA);
    expect(del.status).toBe(200);
    expect((await request(app).get(`/v1/reports-store/${reportId}`).set('Authorization', adminA)).status).toBe(404);
  });
});
