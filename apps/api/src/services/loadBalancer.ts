// Application-level load balancer with round-robin, least-connections, and
// weighted-response-time scheduling, EWMA + p50/p95/p99 latency tracking,
// circuit breaker with cooldown half-open recovery & fail-open fallback, and
// Express middleware with SSE/abort-safe connection accounting.
import { performance } from 'node:perf_hooks';
import type { NextFunction, Request, Response } from 'express';

export type LbStrategy = 'round-robin' | 'least-connections' | 'weighted-response-time';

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

export type LoadBalancerStatus = {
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

const FAILURE_THRESHOLD = 3;
const DEFAULT_CIRCUIT_COOLDOWN_MS = 15_000;
const MAX_LATENCY_SAMPLES = 200;
const EWMA_ALPHA = 0.25;

let circuitCooldownMs = DEFAULT_CIRCUIT_COOLDOWN_MS;
let currentStrategy: LbStrategy = 'least-connections';
let rrCursor = 0;

const latencyRing: number[] = [];
let latencyIdx = 0;

function readNodeCount(): number {
  const parsed = Number(process.env.LB_NODE_COUNT ?? 3);
  if (!Number.isFinite(parsed)) return 3;
  return Math.max(1, Math.min(16, Math.trunc(parsed)));
}

function createPool(count: number): LbNodeState[] {
  const pool: LbNodeState[] = [];
  for (let i = 1; i <= count; i++) {
    pool.push({
      id: `lb-node-${i}`,
      label: `Execution Node ${i}`,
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

let nodes: LbNodeState[] = createPool(readNodeCount());

function recordLatencySample(ms: number): void {
  const safe = Math.max(0, Math.round(ms * 1000) / 1000);
  if (latencyRing.length < MAX_LATENCY_SAMPLES) {
    latencyRing.push(safe);
  } else {
    latencyRing[latencyIdx] = safe;
    latencyIdx = (latencyIdx + 1) % MAX_LATENCY_SAMPLES;
  }
}

function computePercentile(sorted: number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * q) - 1));
  return Math.round(sorted[idx] * 100) / 100;
}

function refreshCooldowns(now: number): void {
  for (const node of nodes) {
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

function pickByStrategy(eligible: LbNodeState[]): LbNodeState {
  if (eligible.length === 1) return eligible[0];

  if (currentStrategy === 'round-robin') {
    const chosen = eligible[rrCursor % eligible.length];
    rrCursor = (rrCursor + 1) % Math.max(1, eligible.length * 1000);
    return chosen;
  }

  if (currentStrategy === 'weighted-response-time') {
    let best = eligible[0];
    let bestScore = Infinity;
    for (const n of eligible) {
      const baseLatency = n.ewmaLatencyMs > 0 ? n.ewmaLatencyMs : 1;
      const weight = Math.max(0.1, n.weight);
      const score = ((n.activeConnections + 1) * baseLatency) / weight;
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

export function selectNode(excludeIds?: Set<string>): LbNodeState {
  const now = Date.now();
  refreshCooldowns(now);

  let eligible = nodes.filter((n) => n.status !== 'open-circuit' && (!excludeIds || !excludeIds.has(n.id)));

  if (eligible.length === 0 && excludeIds && excludeIds.size > 0) {
    eligible = nodes.filter((n) => n.status !== 'open-circuit');
  }

  if (eligible.length > 0) {
    return pickByStrategy(eligible);
  }

  // Fail-open emergency fallback when every node has an open circuit:
  // route to the least-loaded node and mark it degraded so traffic continues.
  let fallback = nodes[0];
  for (let i = 1; i < nodes.length; i++) {
    const candidate = nodes[i];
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

function finalizeNodeExecution(
  node: LbNodeState,
  latencyMs: number,
  isError: boolean,
  opts?: { exemptMetrics?: boolean }
): void {
  node.activeConnections = Math.max(0, node.activeConnections - 1);
  node.lastHandledAt = new Date().toISOString();

  if (opts?.exemptMetrics) return;

  recordLatencySample(latencyMs);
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
  opts?: { retryOnFailure?: boolean }
): Promise<T> {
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
      finalizeNodeExecution(node, elapsed, failed);
    }
  };

  const primary = selectNode();
  try {
    return await attempt(primary);
  } catch (err) {
    if (!opts?.retryOnFailure) throw err;
    const secondary = selectNode(new Set([primary.id]));
    if (secondary.id === primary.id) throw err;
    return await attempt(secondary);
  }
}

export function loadBalancerMiddleware(req: Request, res: Response, next: NextFunction): void {
  const node = selectNode();
  node.activeConnections += 1;
  node.totalRequests += 1;

  const activeNodes = nodes.filter((n) => n.status !== 'open-circuit').length;
  res.setHeader('x-lb-node', node.id);
  res.setHeader('x-lb-strategy', currentStrategy);
  res.setHeader('x-lb-active-nodes', String(activeNodes));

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

    finalizeNodeExecution(node, elapsed, isServerError, { exemptMetrics });
  };

  const onFinish = () => cleanup(false);
  const onClose = () => cleanup(!res.writableEnded || res.destroyed);

  res.once('finish', onFinish);
  res.once('close', onClose);

  void req; // req referenced for Express middleware signature clarity
  next();
}

export function getLoadBalancerStatus(): LoadBalancerStatus {
  refreshCooldowns(Date.now());
  const sorted = [...latencyRing].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const totalRequests = nodes.reduce((acc, n) => acc + n.totalRequests, 0);
  const totalErrors = nodes.reduce((acc, n) => acc + n.totalErrors, 0);
  const activeConnections = nodes.reduce((acc, n) => acc + n.activeConnections, 0);
  const activeNodes = nodes.filter((n) => n.status !== 'open-circuit').length;

  return {
    strategy: currentStrategy,
    failureThreshold: FAILURE_THRESHOLD,
    circuitCooldownMs,
    totalRequests,
    totalErrors,
    activeConnections,
    activeNodes,
    totalNodes: nodes.length,
    latencyMs: {
      p50: computePercentile(sorted, 0.5),
      p95: computePercentile(sorted, 0.95),
      p99: computePercentile(sorted, 0.99),
      avg: sorted.length > 0 ? Math.round((sum / sorted.length) * 100) / 100 : 0,
    },
    nodes: nodes.map((n) => ({ ...n })),
  };
}

export function setLoadBalancerStrategy(strategy: LbStrategy): LbStrategy {
  currentStrategy = strategy;
  return currentStrategy;
}

export function setNodeHealth(nodeId: string, healthy: boolean): LbNodeState | null {
  const node = nodes.find((n) => n.id === nodeId);
  if (!node) return null;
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

export function resetLoadBalancer(opts?: { nodeCount?: number; circuitCooldownMs?: number }): LoadBalancerStatus {
  const count = opts?.nodeCount !== undefined ? Math.max(1, Math.min(16, Math.trunc(opts.nodeCount))) : readNodeCount();
  circuitCooldownMs = opts?.circuitCooldownMs !== undefined ? Math.max(10, opts.circuitCooldownMs) : DEFAULT_CIRCUIT_COOLDOWN_MS;
  nodes = createPool(count);
  currentStrategy = 'least-connections';
  rrCursor = 0;
  latencyRing.length = 0;
  latencyIdx = 0;
  return getLoadBalancerStatus();
}
