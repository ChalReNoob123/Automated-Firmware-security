// Multi-tier application load balancer.
//
// Every /v1/* request is balanced through two independent layers:
//   1. an edge pool (ingress stabilisation / request shaping), and
//   2. the primary application execution pool (backwards-compatible `lb-node-*`).
// A third worker pool is available for background/offline dispatch.
//
// Supported strategies: round-robin, least-connections, weighted-response-time,
// power-of-two-choices, weighted-round-robin and deterministic ip-hash.
// All pools share EWMA + p50/p95/p99 latency tracking, circuit breakers with
// half-open cooldown recovery, fail-open fallback, and SSE/abort-safe
// connection accounting.
import { performance } from 'node:perf_hooks';
import type { NextFunction, Request, Response } from 'express';

export const LB_STRATEGIES = [
  'round-robin',
  'least-connections',
  'weighted-response-time',
  'power-of-two-choices',
  'weighted-round-robin',
  'ip-hash',
] as const;

export type LbStrategy = (typeof LB_STRATEGIES)[number];

export type LbPoolTier = 'edge' | 'application' | 'worker';
export type LbPoolId = 'primary' | 'edge' | 'worker';

export type LbNodeState = {
  id: string;
  label: string;
  weight: number;
  status: 'healthy' | 'degraded' | 'open-circuit';
  activeConnections: number;
  totalRequests: number;
  totalErrors: number;
  consecutiveFailures: number;
  ewmaLatencyMs: number;
  circuitOpenedAt: number | null;
  lastHandledAt: string | null;
};

export type LbPoolStatus = {
  id: string;
  label: string;
  tier: LbPoolTier;
  strategy: LbStrategy;
  failureThreshold: number;
  circuitCooldownMs: number;
  totalRequests: number;
  totalErrors: number;
  activeConnections: number;
  activeNodes: number;
  totalNodes: number;
  latencyMs: {
    p50: number;
    p95: number;
    p99: number;
    avg: number;
  };
  nodes: LbNodeState[];
};

export type LoadBalancerStatus = LbPoolStatus & {
  /** The pool described by the top-level fields (always "primary"). */
  pool: string;
  /** Every independent load-balancer pool managed by this process. */
  balancers: LbPoolStatus[];
  layers: {
    edge: LbPoolStatus;
    primary: LbPoolStatus;
    worker: LbPoolStatus;
  };
};

const FAILURE_THRESHOLD = 3;
const DEFAULT_CIRCUIT_COOLDOWN_MS = 15_000;
const MAX_LATENCY_SAMPLES = 200;
const EWMA_ALPHA = 0.25;

let circuitCooldownMs = DEFAULT_CIRCUIT_COOLDOWN_MS;

type PoolRuntime = {
  id: LbPoolId;
  label: string;
  tier: LbPoolTier;
  nodePrefix: string;
  strategy: LbStrategy;
  nodes: LbNodeState[];
  rrCursor: number;
  smoothWeights: Map<string, number>;
  latencyRing: number[];
  latencyIdx: number;
  defaultCount: () => number;
};

function readBoundedCount(envName: string, fallback: number): number {
  const parsed = Number(process.env[envName] ?? fallback);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(1, Math.min(16, Math.trunc(parsed)));
}

function readNodeCount(): number {
  return readBoundedCount('LB_NODE_COUNT', 3);
}

function createNodes(idPrefix: string, labelPrefix: string, count: number): LbNodeState[] {
  const pool: LbNodeState[] = [];
  for (let i = 1; i <= count; i++) {
    pool.push({
      id: `${idPrefix}-${i}`,
      label: `${labelPrefix} ${i}`,
      weight: 1,
      status: 'healthy',
      activeConnections: 0,
      totalRequests: 0,
      totalErrors: 0,
      consecutiveFailures: 0,
      ewmaLatencyMs: 0,
      circuitOpenedAt: null,
      lastHandledAt: null,
    });
  }
  return pool;
}

function makePool(
  id: LbPoolId,
  label: string,
  tier: LbPoolTier,
  nodePrefix: string,
  labelPrefix: string,
  strategy: LbStrategy,
  count: number,
  defaultCount: () => number
): PoolRuntime {
  return {
    id,
    label,
    tier,
    nodePrefix,
    strategy,
    nodes: createNodes(nodePrefix, labelPrefix, count),
    rrCursor: 0,
    smoothWeights: new Map(),
    latencyRing: [],
    latencyIdx: 0,
    defaultCount,
  };
}

function createPools(opts?: { nodeCount?: number; edgeNodeCount?: number; workerNodeCount?: number }): Map<LbPoolId, PoolRuntime> {
  const primaryCount =
    opts?.nodeCount !== undefined ? Math.max(1, Math.min(16, Math.trunc(opts.nodeCount))) : readNodeCount();
  const edgeCount =
    opts?.edgeNodeCount !== undefined
      ? Math.max(1, Math.min(16, Math.trunc(opts.edgeNodeCount)))
      : readBoundedCount('LB_EDGE_NODE_COUNT', 2);
  const workerCount =
    opts?.workerNodeCount !== undefined
      ? Math.max(1, Math.min(16, Math.trunc(opts.workerNodeCount)))
      : readBoundedCount('LB_WORKER_NODE_COUNT', 2);

  const map = new Map<LbPoolId, PoolRuntime>();
  map.set(
    'primary',
    makePool('primary', 'Primary Application Balancer', 'application', 'lb-node', 'Execution Node', 'least-connections', primaryCount, readNodeCount)
  );
  map.set(
    'edge',
    makePool('edge', 'Edge Ingress Balancer', 'edge', 'edge-node', 'Edge Node', 'power-of-two-choices', edgeCount, () =>
      readBoundedCount('LB_EDGE_NODE_COUNT', 2)
    )
  );
  map.set(
    'worker',
    makePool('worker', 'Background Worker Balancer', 'worker', 'worker-node', 'Worker Node', 'round-robin', workerCount, () =>
      readBoundedCount('LB_WORKER_NODE_COUNT', 2)
    )
  );
  return map;
}

let pools: Map<LbPoolId, PoolRuntime> = createPools();

function getPool(poolId: LbPoolId = 'primary'): PoolRuntime {
  return pools.get(poolId) ?? pools.get('primary')!;
}

function recordLatencySample(pool: PoolRuntime, ms: number): void {
  const safe = Math.max(0, Math.round(ms * 1000) / 1000);
  if (pool.latencyRing.length < MAX_LATENCY_SAMPLES) {
    pool.latencyRing.push(safe);
  } else {
    pool.latencyRing[pool.latencyIdx] = safe;
    pool.latencyIdx = (pool.latencyIdx + 1) % MAX_LATENCY_SAMPLES;
  }
}

function computePercentile(sorted: number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * q) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

function refreshCooldowns(pool: PoolRuntime, now: number): void {
  for (const node of pool.nodes) {
    if (
      node.status === 'open-circuit' &&
      node.circuitOpenedAt !== null &&
      now - node.circuitOpenedAt >= circuitCooldownMs
    ) {
      node.status = 'degraded';
      node.consecutiveFailures = 0;
      node.circuitOpenedAt = null;
    }
  }
}

function hashKeyToIndex(key: string, modulo: number): number {
  // FNV-1a 32-bit deterministic hash for stable ip-hash / session affinity.
  let h = 0x811c9dc5;
  for (let i = 0; i < key.length; i++) {
    h ^= key.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return modulo > 0 ? h % modulo : 0;
}

function loadScore(node: LbNodeState): number {
  const baseLatency = node.ewmaLatencyMs > 0 ? node.ewmaLatencyMs : 1;
  return ((node.activeConnections + 1) * baseLatency) / Math.max(0.1, node.weight);
}

function pickByStrategy(pool: PoolRuntime, eligible: LbNodeState[], hashKey?: string): LbNodeState {
  if (eligible.length === 1) return eligible[0];

  if (pool.strategy === 'round-robin') {
    const chosen = eligible[pool.rrCursor % eligible.length];
    pool.rrCursor = (pool.rrCursor + 1) % Math.max(1, eligible.length * 1000);
    return chosen;
  }

  if (pool.strategy === 'weighted-round-robin') {
    // Smooth weighted round-robin (Nginx algorithm) honouring node.weight.
    let totalWeight = 0;
    let best = eligible[0];
    let bestCurrent = -Infinity;
    for (const n of eligible) {
      const weight = Math.max(0.1, n.weight);
      totalWeight += weight;
      const next = (pool.smoothWeights.get(n.id) ?? 0) + weight;
      pool.smoothWeights.set(n.id, next);
      if (next > bestCurrent || (next === bestCurrent && n.totalRequests < best.totalRequests)) {
        best = n;
        bestCurrent = next;
      }
    }
    pool.smoothWeights.set(best.id, (pool.smoothWeights.get(best.id) ?? 0) - totalWeight);
    return best;
  }

  if (pool.strategy === 'ip-hash') {
    if (hashKey) {
      return eligible[hashKeyToIndex(hashKey, eligible.length)];
    }
    const chosen = eligible[pool.rrCursor % eligible.length];
    pool.rrCursor = (pool.rrCursor + 1) % Math.max(1, eligible.length * 1000);
    return chosen;
  }

  if (pool.strategy === 'power-of-two-choices' || pool.strategy === 'weighted-response-time') {
    if (pool.strategy === 'power-of-two-choices') {
      // Power of two random choices: sample two distinct eligible nodes and pick
      // the one with lower active-load/latency score. O(1) and avoids herd effects.
      const i = Math.floor(Math.random() * eligible.length);
      let j = Math.floor(Math.random() * (eligible.length - 1));
      if (j >= i) j += 1;
      const a = eligible[i];
      const b = eligible[j];
      const sa = loadScore(a);
      const sb = loadScore(b);
      if (sa < sb || (sa === sb && a.totalRequests <= b.totalRequests)) return a;
      return b;
    }

    let best = eligible[0];
    let bestScore = Infinity;
    for (const n of eligible) {
      const score = loadScore(n);
      if (score < bestScore || (score === bestScore && n.totalRequests < best.totalRequests)) {
        best = n;
        bestScore = score;
      }
    }
    return best;
  }

  // Default: 'least-connections' — tie-break by lowest totalRequests so sequential
  // and concurrent traffic both spread evenly across healthy nodes.
  let best = eligible[0];
  for (let i = 1; i < eligible.length; i++) {
    const candidate = eligible[i];
    if (
      candidate.activeConnections < best.activeConnections ||
      (candidate.activeConnections === best.activeConnections &&
        candidate.totalRequests < best.totalRequests)
    ) {
      best = candidate;
    }
  }
  return best;
}

function selectFromPool(pool: PoolRuntime, excludeIds?: Set<string>, hashKey?: string): LbNodeState {
  const now = Date.now();
  refreshCooldowns(pool, now);

  let eligible = pool.nodes.filter((n) => n.status !== 'open-circuit' && (!excludeIds || !excludeIds.has(n.id)));

  if (eligible.length === 0 && excludeIds && excludeIds.size > 0) {
    eligible = pool.nodes.filter((n) => n.status !== 'open-circuit');
  }

  if (eligible.length > 0) {
    return pickByStrategy(pool, eligible, hashKey);
  }

  // Fail-open emergency fallback when every node has an open circuit:
  // route to the least-loaded node and mark it degraded so traffic continues.
  let fallback = pool.nodes[0];
  for (let i = 1; i < pool.nodes.length; i++) {
    const candidate = pool.nodes[i];
    if (
      candidate.activeConnections < fallback.activeConnections ||
      (candidate.activeConnections === fallback.activeConnections &&
        candidate.totalRequests < fallback.totalRequests)
    ) {
      fallback = candidate;
    }
  }
  fallback.status = 'degraded';
  return fallback;
}

export function selectNode(excludeIds?: Set<string>, hashKey?: string, poolId: LbPoolId = 'primary'): LbNodeState {
  return selectFromPool(getPool(poolId), excludeIds, hashKey);
}

function finalizeNodeExecution(
  pool: PoolRuntime,
  node: LbNodeState,
  latencyMs: number,
  isError: boolean,
  opts?: { exemptMetrics?: boolean }
): void {
  node.activeConnections = Math.max(0, node.activeConnections - 1);
  node.lastHandledAt = new Date().toISOString();

  if (opts?.exemptMetrics) return;

  recordLatencySample(pool, latencyMs);
  node.ewmaLatencyMs =
    node.ewmaLatencyMs === 0
      ? Math.round(latencyMs * 100) / 100
      : Math.round((node.ewmaLatencyMs * (1 - EWMA_ALPHA) + latencyMs * EWMA_ALPHA) * 100) / 100;

  if (isError) {
    node.totalErrors += 1;
    node.consecutiveFailures += 1;
    if (node.consecutiveFailures >= FAILURE_THRESHOLD) {
      node.status = 'open-circuit';
      node.circuitOpenedAt = Date.now();
    }
  } else {
    node.consecutiveFailures = 0;
    if (node.status === 'degraded') {
      node.status = 'healthy';
      node.circuitOpenedAt = null;
    }
  }
}

export async function dispatch<T>(
  fn: (node: LbNodeState) => Promise<T> | T,
  opts?: { retryOnFailure?: boolean; poolId?: LbPoolId; hashKey?: string }
): Promise<T> {
  const pool = getPool(opts?.poolId ?? 'primary');
  const attempt = async (node: LbNodeState): Promise<T> => {
    node.activeConnections += 1;
    node.totalRequests += 1;
    const t0 = performance.now();
    let failed = false;
    try {
      return await fn(node);
    } catch (err) {
      failed = true;
      throw err;
    } finally {
      const elapsed = performance.now() - t0;
      finalizeNodeExecution(pool, node, elapsed, failed);
    }
  };

  const primary = selectFromPool(pool, undefined, opts?.hashKey);
  try {
    return await attempt(primary);
  } catch (err) {
    if (!opts?.retryOnFailure) throw err;
    const secondary = selectFromPool(pool, new Set([primary.id]), opts?.hashKey);
    if (secondary.id === primary.id) throw err;
    return await attempt(secondary);
  }
}

function clientAffinityKey(req: Request): string | undefined {
  const h = req?.headers;
  if (h && typeof h === 'object') {
    const raw = h['x-lb-affinity'] ?? h['x-request-id'] ?? h['x-forwarded-for'] ?? h['x-real-ip'];
    if (Array.isArray(raw)) return raw[0];
    if (typeof raw === 'string' && raw.trim()) return raw.split(',')[0].trim();
  }
  const anyReq = req as unknown as { ip?: string };
  return typeof anyReq?.ip === 'string' && anyReq.ip ? anyReq.ip : undefined;
}

export function loadBalancerMiddleware(req: Request, res: Response, next: NextFunction): void {
  const edgePool = getPool('edge');
  const primaryPool = getPool('primary');
  const hashKey = clientAffinityKey(req);

  // Layer 1: edge ingress balancing. Layer 2: application execution pool.
  const edgeNode = selectFromPool(edgePool, undefined, hashKey);
  edgeNode.activeConnections += 1;
  edgeNode.totalRequests += 1;

  const node = selectFromPool(primaryPool, undefined, hashKey);
  node.activeConnections += 1;
  node.totalRequests += 1;

  const activeNodes = primaryPool.nodes.filter((n) => n.status !== 'open-circuit').length;
  const activeEdgeNodes = edgePool.nodes.filter((n) => n.status !== 'open-circuit').length;
  res.setHeader('x-lb-node', node.id);
  res.setHeader('x-lb-strategy', primaryPool.strategy);
  res.setHeader('x-lb-active-nodes', String(activeNodes));
  res.setHeader('x-lb-pool', primaryPool.id);
  res.setHeader('x-lb-edge-node', edgeNode.id);
  res.setHeader('x-lb-edge-strategy', edgePool.strategy);
  res.setHeader('x-lb-edge-active-nodes', String(activeEdgeNodes));
  res.setHeader('x-lb-pools', String(pools.size));

  const t0 = performance.now();
  let cleaned = false;

  const cleanup = (aborted: boolean) => {
    if (cleaned) return;
    cleaned = true;
    res.off('finish', onFinish);
    res.off('close', onClose);

    const contentType = String(res.getHeader('content-type') ?? '').toLowerCase();
    const isSse = contentType.includes('text/event-stream');
    const isClientAborted = aborted || res.destroyed || !res.writableEnded;
    const exemptMetrics = isSse || isClientAborted;
    const isServerError = !exemptMetrics && res.statusCode >= 500;
    const elapsed = performance.now() - t0;

    finalizeNodeExecution(edgePool, edgeNode, elapsed, isServerError, { exemptMetrics });
    finalizeNodeExecution(primaryPool, node, elapsed, isServerError, { exemptMetrics });
  };

  const onFinish = () => cleanup(false);
  const onClose = () => cleanup(!res.writableEnded || res.destroyed);

  res.once('finish', onFinish);
  res.once('close', onClose);

  void next;
  next();
}

function poolStatus(pool: PoolRuntime): LbPoolStatus {
  refreshCooldowns(pool, Date.now());
  const sorted = [...pool.latencyRing].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const totalRequests = pool.nodes.reduce((acc, n) => acc + n.totalRequests, 0);
  const totalErrors = pool.nodes.reduce((acc, n) => acc + n.totalErrors, 0);
  const activeConnections = pool.nodes.reduce((acc, n) => acc + n.activeConnections, 0);
  const activeNodes = pool.nodes.filter((n) => n.status !== 'open-circuit').length;

  return {
    id: pool.id,
    label: pool.label,
    tier: pool.tier,
    strategy: pool.strategy,
    failureThreshold: FAILURE_THRESHOLD,
    circuitCooldownMs,
    totalRequests,
    totalErrors,
    activeConnections,
    activeNodes,
    totalNodes: pool.nodes.length,
    latencyMs: {
      p50: computePercentile(sorted, 0.5),
      p95: computePercentile(sorted, 0.95),
      p99: computePercentile(sorted, 0.99),
      avg: sorted.length > 0 ? Math.round((sum / sorted.length) * 100) / 100 : 0,
    },
    nodes: pool.nodes.map((n) => ({ ...n })),
  };
}

export function getLoadBalancerStatus(poolId: LbPoolId = 'primary'): LoadBalancerStatus {
  const primary = poolStatus(getPool('primary'));
  const edge = poolStatus(getPool('edge'));
  const worker = poolStatus(getPool('worker'));
  const balancers = [edge, primary, worker];
  const selected = poolId === 'primary' ? primary : poolStatus(getPool(poolId));
  return {
    ...selected,
    pool: selected.id,
    balancers,
    layers: { edge, primary, worker },
  };
}

export function getLoadBalancerPoolStatus(poolId: LbPoolId): LbPoolStatus {
  return poolStatus(getPool(poolId));
}

export function setLoadBalancerStrategy(strategy: LbStrategy, opts?: { poolId?: LbPoolId }): LbStrategy {
  const pool = getPool(opts?.poolId ?? 'primary');
  if (!LB_STRATEGIES.includes(strategy)) {
    throw new Error(`Unsupported load-balancer strategy: ${String(strategy)}`);
  }
  pool.strategy = strategy;
  pool.rrCursor = 0;
  pool.smoothWeights.clear();
  return pool.strategy;
}

export function setNodeHealth(nodeId: string, healthy: boolean, poolId?: LbPoolId): LbNodeState | null {
  const candidatePools = poolId ? [getPool(poolId)] : [getPool('primary'), getPool('edge'), getPool('worker')];
  for (const pool of candidatePools) {
    const node = pool.nodes.find((n) => n.id === nodeId);
    if (!node) continue;
    if (healthy) {
      node.status = 'healthy';
      node.consecutiveFailures = 0;
      node.circuitOpenedAt = null;
    } else {
      node.status = 'open-circuit';
      node.circuitOpenedAt = Date.now();
    }
    return { ...node };
  }
  return null;
}

export function setNodeWeight(nodeId: string, weight: number, poolId?: LbPoolId): LbNodeState | null {
  const safeWeight = Math.max(0.1, Math.min(100, Number.isFinite(weight) ? weight : 1));
  const candidatePools = poolId ? [getPool(poolId)] : [getPool('primary'), getPool('edge'), getPool('worker')];
  for (const pool of candidatePools) {
    const node = pool.nodes.find((n) => n.id === nodeId);
    if (!node) continue;
    node.weight = Math.round(safeWeight * 100) / 100;
    pool.smoothWeights.clear();
    return { ...node };
  }
  return null;
}

export function resetLoadBalancer(opts?: {
  nodeCount?: number;
  edgeNodeCount?: number;
  workerNodeCount?: number;
  circuitCooldownMs?: number;
}): LoadBalancerStatus {
  circuitCooldownMs =
    opts?.circuitCooldownMs !== undefined ? Math.max(10, opts.circuitCooldownMs) : DEFAULT_CIRCUIT_COOLDOWN_MS;
  pools = createPools(opts);
  // Primary resets to least-connections (historical contract); secondary pools
  // keep their specialised defaults from createPools.
  const primary = getPool('primary');
  primary.strategy = 'least-connections';
  return getLoadBalancerStatus();
}
