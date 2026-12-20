import { Router } from 'express';
import { z } from 'zod';
import { buildAttackGraph, createGraphStore, layoutForce, shortestPaths, demoSample, type AttackGraph, type AttackPath, type GraphStore } from '@sentinelforge/graph-service';
import { requireAuth } from '../middleware/rbac.js';

const router = Router();
const orgStores = new Map<string, { store: GraphStore; graph: AttackGraph; paths: AttackPath[] }>();

const taintPathSchema = z.object({ source: z.string().min(1).max(128), sink: z.string().min(1).max(128), path: z.array(z.string().min(1).max(128)).min(2).max(64) });

// POST /v1/graph/build — build + lay out + rank the attack graph from discovery evidence.
router.post('/build', requireAuth, async (req, res) => {
  const p = z
    .object({ taintPaths: z.array(taintPathSchema).min(1).max(200), secrets: z.array(z.object({ ruleId: z.string().max(128) })).max(200).optional() })
    .safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message });
  const org = (req as unknown as { user?: { org?: string } }).user?.org ?? '';
  const graph = layoutForce(buildAttackGraph(p.data));
  const paths = shortestPaths(graph);
  if (org) {
    const store = orgStores.get(org)?.store ?? createGraphStore();
    await store.upsert(graph).catch(() => undefined);
    orgStores.set(org, { store, graph, paths });
  }
  res.status(201).json({ graph, paths });
});

// GET /v1/graph/latest — returns the caller org's latest computed attack graph.
router.get('/latest', requireAuth, (req, res) => {
  const org = (req as unknown as { user?: { org?: string } }).user?.org ?? '';
  const entry = orgStores.get(org);
  if (!entry) return res.json({ graph: { nodes: [], edges: [] }, paths: [] });
  res.json({ graph: entry.graph, paths: entry.paths });
});

// GET /v1/graph/demo — sample aggregate for local previews only. Disabled in
// production unless explicitly enabled (production must serve real tenant data).
router.get('/demo', (_req, res) => {
  if (process.env.NODE_ENV === 'production' && process.env.ALLOW_DEMO_ROUTES !== '1') {
    return res.status(404).json({ error: 'demo route is disabled in production' });
  }
  res.json(demoSample());
});

export default router;
