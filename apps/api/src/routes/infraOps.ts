// Infrastructure Operations Routes (/v1/ops):
// - Application-level Load Balancer status & runtime configuration
// - Continuous 24/7 Security Self-Scanner status, manual trigger & toggle
import { Router, type Request } from 'express';
import { z } from 'zod';
import { audit } from '../db.js';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import {
  getLoadBalancerStatus,
  resetLoadBalancer,
  setLoadBalancerStrategy,
  setNodeHealth,
} from '../services/loadBalancer.js';
import {
  getSelfScanStatus,
  pauseSelfScanner,
  resolveSelfScanPresetMs,
  resumeSelfScanner,
  runSelfScan,
} from '../services/selfScanner.js';

const router = Router();

type Authed = { user: { sub: string; org: string; role: string } };
const userOf = (req: Request) => (req as unknown as Authed).user;

router.get('/load-balancer/status', requireAuth, (_req, res) => {
  res.json(getLoadBalancerStatus());
});

const lbConfigSchema = z
  .object({
    strategy: z.enum(['round-robin', 'least-connections', 'weighted-response-time']).optional(),
    nodeHealth: z
      .object({
        nodeId: z.string().min(1).max(64),
        healthy: z.boolean(),
      })
      .optional(),
    reset: z.boolean().optional(),
  })
  .refine((v) => v.strategy !== undefined || v.nodeHealth !== undefined || v.reset !== undefined, {
    message: 'At least one of strategy, nodeHealth, or reset is required',
  });

router.post('/load-balancer/config', requireAuth, requirePerm('scan:run'), async (req, res) => {
  const parsed = lbConfigSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({
      error: parsed.error.issues[0]?.message ?? 'Invalid load-balancer config payload',
      details: parsed.error.flatten(),
    });
  }

  const u = userOf(req);
  if (parsed.data.reset) {
    resetLoadBalancer();
  }
  if (parsed.data.strategy) {
    setLoadBalancerStrategy(parsed.data.strategy);
  }
  if (parsed.data.nodeHealth) {
    const updated = setNodeHealth(parsed.data.nodeHealth.nodeId, parsed.data.nodeHealth.healthy);
    if (!updated) {
      return res.status(404).json({ error: `Unknown load-balancer node: ${parsed.data.nodeHealth.nodeId}` });
    }
  }

  await audit('lb_config_updated', { userId: u.sub, orgId: u.org, ip: req.ip }).catch(() => undefined);
  res.json(getLoadBalancerStatus());
});

router.get('/self-scan/status', requireAuth, (_req, res) => {
  res.json(getSelfScanStatus());
});

router.post('/self-scan/run', requireAuth, requirePerm('scan:run'), async (req, res) => {
  const u = userOf(req);
  const report = await runSelfScan({ trigger: 'manual' });
  await audit('self_scan_manual_triggered', { userId: u.sub, orgId: u.org, ip: req.ip }).catch(() => undefined);
  res.json(report);
});

const selfScanToggleSchema = z.object({
  enabled: z.boolean(),
  intervalMs: z.number().int().min(1000).max(3_600_000).optional(),
});

router.post('/self-scan/toggle', requireAuth, requirePerm('scan:run'), async (req, res) => {
  const parsed = selfScanToggleSchema.safeParse(req.body);
  if (!parsed.success) {
    return res.status(400).json({
      error: parsed.error.issues[0]?.message ?? 'Invalid self-scanner toggle payload',
      details: parsed.error.flatten(),
    });
  }

  const u = userOf(req);
  if (parsed.data.enabled) {
    const safePreset = parsed.data.intervalMs !== undefined ? resolveSelfScanPresetMs(parsed.data.intervalMs) : undefined;
    resumeSelfScanner(safePreset);
  } else {
    pauseSelfScanner();
  }

  await audit('self_scanner_toggled', { userId: u.sub, orgId: u.org, ip: req.ip }).catch(() => undefined);
  res.json(getSelfScanStatus());
});

export default router;
