import { Router, type Request } from 'express';
import { z } from 'zod';
import {
  analyzeEntropy,
  extractStrings,
  getMlModelCard,
  inspectElfHardening,
  parseElf,
  predictFirmwareVulnerability,
} from '@sentinelforge/workers';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import { getFirmware, listFindings } from '../store.js';
import {
  emitMlAlertFromReport,
  getMlRuntimeStats,
  getOrgMlAlerts,
  onOrgMlAlert,
  type MlAlertRecord,
} from '../services/mlAlertService.js';

export type { MlAlertRecord };

type Authed = { user: { sub: string; org: string; role: string } };
const userOf = (req: Request) => (req as unknown as Authed).user;

const predictSchema = z.object({
  text: z.string().max(200_000).optional(),
  firmwareId: z.string().min(1).max(128).optional(),
  sourceLabel: z.string().min(1).max(120).optional(),
});

const router = Router();

// GET /v1/ml/model-info — public read-only model card + live throughput stats
router.get('/model-info', (_req, res) => {
  const card = getMlModelCard();
  res.json({
    ...card,
    runtime: getMlRuntimeStats(),
  });
});

// POST /v1/ml/predict — real-time ML vulnerability detection on text or uploaded firmware
router.post('/predict', requireAuth, requirePerm('scan:run'), async (req, res) => {
  const parsed = predictSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid prediction payload' });
  }
  const u = userOf(req);
  let text = parsed.data.text ?? '';
  let binary: Uint8Array | undefined;
  let hardening = null;
  let entropy = null;
  let sourceLabel = parsed.data.sourceLabel?.trim() || 'inline-firmware-snippet';
  let firmwareId: string | null = null;

  if (parsed.data.firmwareId) {
    const fw = await getFirmware(u.org, parsed.data.firmwareId);
    if (!fw) {
      return res.status(404).json({ error: 'Firmware image not found in your organization' });
    }
    firmwareId = fw.record.id;
    sourceLabel = parsed.data.sourceLabel?.trim() || `firmware:${fw.record.version || fw.record.id.slice(0, 8)}`;
    binary = fw.data;
    const elf = parseElf(fw.data);
    hardening = elf.valid ? inspectElfHardening(fw.data) : null;
    entropy = analyzeEntropy(fw.data);
    const extracted = extractStrings(fw.data, { minLen: 4 }).slice(0, 200_000);
    text = text ? `${text}\n${extracted}` : extracted;
  }

  if (!text.trim() && (!binary || binary.length === 0)) {
    return res.status(400).json({ error: 'Provide either firmware text/code or a valid firmwareId' });
  }

  const report = predictFirmwareVulnerability({ text, binary, hardening, entropy });
  const alert = emitMlAlertFromReport({
    orgId: u.org,
    sourceLabel,
    firmwareId,
    report,
  });

  res.json({ alert, report });
});

// GET /v1/ml/alerts — org-scoped real-time alert history & severity/category aggregates
router.get('/alerts', requireAuth, async (req, res) => {
  const u = userOf(req);
  const limit = Number(req.query.limit ?? 50) || 50;
  const orgAlerts = getOrgMlAlerts(u.org, limit);

  const byTier = { critical: 0, high: 0, medium: 0, low: 0 };
  const byCategory: Record<string, number> = {};
  for (const a of orgAlerts) {
    byTier[a.riskTier] += 1;
    for (const c of a.topCategories) byCategory[c] = (byCategory[c] ?? 0) + 1;
  }

  let orgFindingsCount = 0;
  try {
    const fRows = await listFindings(u.org, { limit: 100 });
    orgFindingsCount = fRows.length;
  } catch {
    /* non-fatal summary read */
  }

  const avgRisk =
    orgAlerts.length > 0
      ? Math.round((orgAlerts.reduce((s, a) => s + a.riskScore, 0) / orgAlerts.length) * 10) / 10
      : 0;
  const avgLatencyMs =
    orgAlerts.length > 0
      ? Math.round((orgAlerts.reduce((s, a) => s + a.latencyMs, 0) / orgAlerts.length) * 100) / 100
      : 0;

  res.json({
    alerts: orgAlerts,
    summary: {
      total: orgAlerts.length,
      avgRisk,
      avgLatencyMs,
      byTier,
      byCategory: Object.entries(byCategory)
        .map(([category, count]) => ({ category, count }))
        .sort((a, b) => b.count - a.count),
      orgFindingsCount,
    },
    trend: [...orgAlerts].reverse().map((a) => ({
      id: a.id,
      riskScore: a.riskScore,
      tier: a.riskTier,
      ts: a.createdAt,
    })),
  });
});

// GET /v1/ml/alerts/live — Server-Sent Events stream of org-scoped real-time ML alerts
router.get('/alerts/live', requireAuth, (req, res) => {
  const u = userOf(req);
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();

  let closed = false;
  const send = (chunk: string) => {
    if (closed || res.writableEnded || res.destroyed) return;
    try {
      res.write(chunk);
    } catch {
      closed = true;
    }
  };

  send(`event: ready\ndata: ${JSON.stringify({ ok: true, modelId: getMlModelCard().modelId })}\n\n`);

  const detach = onOrgMlAlert(u.org, (alert) => {
    send(`event: alert\ndata: ${JSON.stringify(alert)}\n\n`);
  });

  const keepAlive = setInterval(() => {
    send(': keepalive\n\n');
  }, 20_000);

  req.on('close', () => {
    closed = true;
    clearInterval(keepAlive);
    detach();
  });
});

export default router;
