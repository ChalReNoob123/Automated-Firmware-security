import { Router, type Request } from 'express';
import { z } from 'zod';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import {
  computeReportsAnalytics,
  deleteReportRecord,
  getReportRecord,
  getSupabaseStatus,
  listReportRecords,
  saveReportRecord,
} from '../services/supabaseStore.js';

type Authed = { user: { sub: string; org: string; role: string } };
const userOf = (req: Request) => (req as unknown as Authed).user;

const saveSchema = z.object({
  reportKind: z
    .enum([
      'executive-dossier',
      'attack-simulation',
      'ml-scan',
      'device-lab',
      'zero-day-hunt',
      'compliance-vex',
    ])
    .default('executive-dossier'),
  title: z.string().min(2).max(160),
  deviceId: z.string().max(128).nullable().optional(),
  firmwareId: z.string().max(128).nullable().optional(),
  severity: z.enum(['critical', 'high', 'medium', 'low', 'info']).default('info'),
  riskScore: z.number().min(0).max(100).default(0),
  findingsCount: z.number().int().min(0).max(100_000).default(0),
  cvesCount: z.number().int().min(0).max(100_000).default(0),
  provenance: z.string().min(2).max(80).optional(),
  summary: z.string().max(2000).default(''),
  payload: z.record(z.string(), z.unknown()).default({}),
});

const router = Router();

// GET /v1/reports-store/status — public-safe persistence backend indicator (zero secrets)
router.get('/status', (_req, res) => {
  res.json(getSupabaseStatus());
});

// GET /v1/reports-store — org-scoped archived reports + aggregated analytics summary
router.get('/', requireAuth, async (req, res) => {
  const u = userOf(req);
  const limit = Number(req.query.limit ?? 50) || 50;
  try {
    const { backend, reports } = await listReportRecords(u.org, limit);
    res.json({
      backend,
      status: getSupabaseStatus(),
      reports,
      analytics: computeReportsAnalytics(reports),
    });
  } catch {
    res.status(502).json({ error: 'Report store query failed' });
  }
});

// POST /v1/reports-store — persist report snapshot with SHA-256 digest
router.post('/', requireAuth, requirePerm('triage:write'), async (req, res) => {
  const parsed = saveSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid report payload' });
  }
  const u = userOf(req);
  try {
    const result = await saveReportRecord({
      orgId: u.org,
      createdBy: u.sub,
      ...parsed.data,
    });
    res.status(201).json(result);
  } catch {
    res.status(502).json({ error: 'Report store write failed' });
  }
});

// GET /v1/reports-store/:id — fetch single org-scoped report
router.get('/:id', requireAuth, async (req, res) => {
  const u = userOf(req);
  const id = String(req.params.id ?? '');
  try {
    const report = await getReportRecord(u.org, id);
    if (!report) return res.status(404).json({ error: 'Report not found' });
    res.json({ report });
  } catch {
    res.status(502).json({ error: 'Report store lookup failed' });
  }
});

// DELETE /v1/reports-store/:id — remove org-scoped report
router.delete('/:id', requireAuth, requirePerm('write:all'), async (req, res) => {
  const u = userOf(req);
  const id = String(req.params.id ?? '');
  try {
    const deleted = await deleteReportRecord(u.org, id);
    if (!deleted) return res.status(404).json({ error: 'Report not found' });
    res.json({ ok: true, id });
  } catch {
    res.status(502).json({ error: 'Report store delete failed' });
  }
});

export default router;
