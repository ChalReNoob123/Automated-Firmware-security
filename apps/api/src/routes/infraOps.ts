// Infrastructure Operations Routes (/v1/ops):
// - Application-level Load Balancer status & runtime configuration
//   (edge ingress pool, primary application pool, and background worker pool)
// - Continuous 24/7 Security Self-Scanner status, manual trigger & toggle
import { Router, type Request } from 'express';
import { z } from 'zod';
import { audit } from '../db.js';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import {
  LB_STRATEGIES,
  getLoadBalancerStatus,
  resetLoadBalancer,
  setLoadBalancerStrategy,
  setNodeHealth,
  setNodeWeight,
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

const lbPoolSchema = z.enum(['primary', 'edge', 'worker']);
const lbStrategySchema = z.enum(LB_STRATEGIES);

router.get('/load-balancer/status', requireAuth, (_req, res) => {
  res.json(getLoadBalancerStatus());
});

const lbConfigSchema = z
  .object({
    strategy: lbStrategySchema.optional(),
    poolId: lbPoolSchema.optional(),
    nodeHealth: z
      .object({
        nodeId: z.string().min(1).max(64),
        healthy: z.boolean(),
        poolId: lbPoolSchema.optional(),
      })
      .optional(),
    nodeWeight: z
      .object({
        nodeId: z.string().min(1).max(64),
        weight: z.number().min(1).max(100),
        poolId: lbPoolSchema.optional(),
      })
      .optional(),
    reset: z.boolean().optional(),
    resetOptions: z
      .object({
        nodeCount: z.number().int().min(1).max(16).optional(),
        edgeNodeCount: z.number().int().min(1).max(16).optional(),
        workerNodeCount: z.number().int().min(1).max(16).optional(),
        circuitCooldownMs: z.number().int().min(10).max(600_000).optional(),
      })
      .optional(),
  })
  .refine(
    (v) =>
      v.strategy !== undefined ||
      v.nodeHealth !== undefined ||
      v.nodeWeight !== undefined ||
      v.reset !== undefined,
    {
      message: 'At least one of strategy, nodeHealth, nodeWeight, or reset is required',
    }
  );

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
    resetLoadBalancer(parsed.data.reset ? parsed.data.resetOptions : undefined);
  }
  if (parsed.data.strategy) {
    setLoadBalancerStrategy(parsed.data.strategy, { poolId: parsed.data.poolId });
  }
  if (parsed.data.nodeHealth) {
    const updated = setNodeHealth(
      parsed.data.nodeHealth.nodeId,
      parsed.data.nodeHealth.healthy,
      parsed.data.nodeHealth.poolId ?? parsed.data.poolId
    );
    if (!updated) {
      return res.status(404).json({ error: `Unknown load-balancer node: ${parsed.data.nodeHealth.nodeId}` });
    }
  }
  if (parsed.data.nodeWeight) {
    const updated = setNodeWeight(
      parsed.data.nodeWeight.nodeId,
      parsed.data.nodeWeight.weight,
      parsed.data.nodeWeight.poolId ?? parsed.data.poolId
    );
    if (!updated) {
      return res.status(404).json({ error: `Unknown load-balancer node: ${parsed.data.nodeWeight.nodeId}` });
    }
  }

  await audit('lb_config_updated', {
    userId: u.sub,
    orgId: u.org,
    ip: req.ip,
    targetId: parsed.data.poolId ?? 'primary',
  }).catch(() => undefined);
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
