import { EventEmitter } from 'node:events';
import { randomBytes } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import express from 'express';
import request from 'supertest';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { app } from '../src/app.js';
import { signAccess } from '../src/auth.js';
import { getSiemEvents } from '../src/db.js';
import { createOrg } from '../src/store.js';
import {
  LB_STRATEGIES,
  dispatch,
  getLoadBalancerPoolStatus,
  getLoadBalancerStatus,
  loadBalancerMiddleware,
  resetLoadBalancer,
  selectNode,
  setLoadBalancerStrategy,
  setNodeHealth,
  setNodeWeight,
} from '../src/services/loadBalancer.js';
import {
  getSelfScanStatus,
  MAX_SCAN_HISTORY,
  pauseSelfScanner,
  registerSelfScanProbe,
  resumeSelfScanner,
  runSelfScan,
  setSelfScannerApp,
  setSelfScanProbeOverrides,
  startSelfScannerLoop,
  stopSelfScannerLoop,
} from '../src/services/selfScanner.js';

function authHeader(
  role: 'Owner' | 'Admin' | 'Analyst' | 'Viewer' | 'Auditor' = 'Analyst',
  orgId = '00000000-0000-4000-8000-000000000001'
): string {
  const { token } = signAccess({
    id: `user-${role.toLowerCase()}`,
    orgId,
    role,
  });
  return `Bearer ${token}`;
}

describe('Application-level Load Balancer', () => {
  beforeEach(() => {
    resetLoadBalancer();
  });

  it('distributes concurrent dispatch calls evenly across nodes in least-connections and round-robin', async () => {
    setLoadBalancerStrategy('least-connections');
    const seenLeast = new Set<string>();
    await Promise.all(
      Array.from({ length: 9 }, () =>
        dispatch(async (node) => {
          seenLeast.add(node.id);
          await new Promise((r) => setTimeout(r, 10));
          return node.id;
        })
      )
    );
    expect(seenLeast).toEqual(new Set(['lb-node-1', 'lb-node-2', 'lb-node-3']));

    resetLoadBalancer();
    setLoadBalancerStrategy('round-robin');
    const order: string[] = [];
    for (let i = 0; i < 6; i++) {
      const id = await dispatch((node) => node.id);
      order.push(id);
    }
    expect(order).toEqual([
      'lb-node-1',
      'lb-node-2',
      'lb-node-3',
      'lb-node-1',
      'lb-node-2',
      'lb-node-3',
    ]);
  });

  it('supports weighted-response-time scheduling and tracks p50/p95/p99 latency', async () => {
    setLoadBalancerStrategy('weighted-response-time');
    const handledCounts = new Map<string, number>();
    await Promise.all(
      Array.from({ length: 12 }, (_, idx) =>
        dispatch(async (node) => {
          handledCounts.set(node.id, (handledCounts.get(node.id) ?? 0) + 1);
          await new Promise((r) => setTimeout(r, idx % 3 === 0 ? 12 : 2));
          return node.id;
        })
      )
    );

    const status = getLoadBalancerStatus();
    expect(status.strategy).toBe('weighted-response-time');
    expect(status.totalRequests).toBe(12);
    expect(status.activeConnections).toBe(0);
    expect(status.latencyMs.p50).toBeGreaterThanOrEqual(0);
    expect(status.latencyMs.p95).toBeGreaterThanOrEqual(status.latencyMs.p50);
    expect(status.latencyMs.p99).toBeGreaterThanOrEqual(status.latencyMs.p95);
    expect(handledCounts.size).toBe(3);
  });

  it('opens circuit after 3 consecutive failures, retries on healthy node, and recovers after cooldown', async () => {
    resetLoadBalancer({ nodeCount: 3, circuitCooldownMs: 60 });
    setNodeHealth('lb-node-2', false);
    setNodeHealth('lb-node-3', false);

    // 3 consecutive failures on lb-node-1 open its circuit
    for (let i = 0; i < 3; i++) {
      await expect(
        dispatch(() => {
          throw new Error('backend timeout');
        })
      ).rejects.toThrow('backend timeout');
    }

    let status = getLoadBalancerStatus();
    const node1 = status.nodes.find((n) => n.id === 'lb-node-1');
    expect(node1?.status).toBe('open-circuit');
    expect(node1?.consecutiveFailures).toBe(3);

    // Fail-open emergency fallback when all nodes are open-circuit
    const fallbackNode = selectNode();
    expect(fallbackNode.status).toBe('degraded');

    // Bring node-2 back healthy and test retryOnFailure across nodes
    setNodeHealth('lb-node-2', true);
    setNodeHealth('lb-node-1', true);
    setLoadBalancerStrategy('round-robin');
    const result = await dispatch(
      (node) => {
        if (node.id === 'lb-node-1') throw new Error('transient node-1 error');
        return `ok:${node.id}`;
      },
      { retryOnFailure: true }
    );
    expect(result).toBe('ok:lb-node-2');

    // Cooldown recovery: open lb-node-3, wait past 60ms cooldown, succeed -> returns to healthy
    setNodeHealth('lb-node-3', false);
    await new Promise((r) => setTimeout(r, 75));
    setNodeHealth('lb-node-1', false);
    setNodeHealth('lb-node-2', false);
    // Only lb-node-3 has expired cooldown -> transitions open-circuit -> degraded -> healthy on success
    const recovered = await dispatch((node) => node.id);
    expect(recovered).toBe('lb-node-3');
    status = getLoadBalancerStatus();
    expect(status.nodes.find((n) => n.id === 'lb-node-3')?.status).toBe('healthy');
  });

  it('attaches x-lb-* headers on /v1/* HTTP requests and distributes concurrent requests without leaking connections', async () => {
    const responses = await Promise.all(
      Array.from({ length: 6 }, () => request(app).get('/v1/modules'))
    );
    const seenNodes = new Set<string>();
    for (const res of responses) {
      expect(res.status).toBe(200);
      expect(res.headers['x-lb-node']).toMatch(/^lb-node-\d+$/);
      expect(res.headers['x-lb-strategy']).toBe('least-connections');
      expect(res.headers['x-lb-active-nodes']).toBe('3');
      seenNodes.add(String(res.headers['x-lb-node']));
    }
    expect(seenNodes.size).toBeGreaterThanOrEqual(2);
    expect(getLoadBalancerStatus().activeConnections).toBe(0);
  });

  it('exempts SSE streams and client-aborted streams from EWMA latency and circuit-breaker failures without leaking activeConnections', () => {
    resetLoadBalancer({ nodeCount: 1 });

    // Simulate SSE response finishing
    const sseRes = new EventEmitter() as EventEmitter & {
      headers: Record<string, string>;
      statusCode: number;
      writableEnded: boolean;
      destroyed: boolean;
      setHeader(k: string, v: string): void;
      getHeader(k: string): string | undefined;
    };
    sseRes.headers = {};
    sseRes.statusCode = 200;
    sseRes.writableEnded = true;
    sseRes.destroyed = false;
    sseRes.setHeader = (k, v) => {
      sseRes.headers[k.toLowerCase()] = v;
    };
    sseRes.getHeader = (k) => sseRes.headers[k.toLowerCase()];
    sseRes.setHeader('content-type', 'text/event-stream');

    loadBalancerMiddleware({} as Request, sseRes as unknown as Response, (() => undefined) as NextFunction);
    expect(getLoadBalancerStatus().activeConnections).toBe(1);
    sseRes.emit('finish');
    sseRes.emit('close'); // duplicate close after finish must be idempotent
    let status = getLoadBalancerStatus();
    expect(status.activeConnections).toBe(0);
    expect(status.nodes[0].ewmaLatencyMs).toBe(0);
    expect(status.nodes[0].totalErrors).toBe(0);

    // Simulate client-aborted 500 stream closing before finish
    const abortRes = new EventEmitter() as EventEmitter & {
      headers: Record<string, string>;
      statusCode: number;
      writableEnded: boolean;
      destroyed: boolean;
      setHeader(k: string, v: string): void;
      getHeader(k: string): string | undefined;
    };
    abortRes.headers = {};
    abortRes.statusCode = 500;
    abortRes.writableEnded = false;
    abortRes.destroyed = true;
    abortRes.setHeader = (k, v) => {
      abortRes.headers[k.toLowerCase()] = v;
    };
    abortRes.getHeader = (k) => abortRes.headers[k.toLowerCase()];

    loadBalancerMiddleware({} as Request, abortRes as unknown as Response, (() => undefined) as NextFunction);
    expect(getLoadBalancerStatus().activeConnections).toBe(1);
    abortRes.emit('close');
    status = getLoadBalancerStatus();
    expect(status.activeConnections).toBe(0);
    expect(status.nodes[0].consecutiveFailures).toBe(0);
    expect(status.nodes[0].status).toBe('healthy');
  });

  it('exposes layered edge/primary/worker pools with independent strategies, health, and weights', async () => {
    resetLoadBalancer({ nodeCount: 3, edgeNodeCount: 2, workerNodeCount: 2, circuitCooldownMs: 60 });
    const status = getLoadBalancerStatus();
    expect(status.pool).toBe('primary');
    expect(status.balancers).toHaveLength(3);
    expect(status.balancers.map((b) => b.id)).toEqual(['edge', 'primary', 'worker']);
    expect(status.layers.edge.tier).toBe('edge');
    expect(status.layers.edge.nodes.map((n) => n.id)).toEqual(['edge-node-1', 'edge-node-2']);
    expect(status.layers.edge.strategy).toBe('power-of-two-choices');
    expect(status.layers.worker.nodes.map((n) => n.id)).toEqual(['worker-node-1', 'worker-node-2']);
    expect(status.layers.worker.strategy).toBe('round-robin');
    expect(LB_STRATEGIES).toEqual([
      'round-robin',
      'least-connections',
      'weighted-response-time',
      'power-of-two-choices',
      'weighted-round-robin',
      'ip-hash',
    ]);

    // Independent strategy selection per pool
    setLoadBalancerStrategy('ip-hash', { poolId: 'edge' });
    setLoadBalancerStrategy('weighted-round-robin', { poolId: 'worker' });
    expect(getLoadBalancerPoolStatus('edge').strategy).toBe('ip-hash');
    expect(getLoadBalancerPoolStatus('primary').strategy).toBe('least-connections');
    expect(getLoadBalancerPoolStatus('worker').strategy).toBe('weighted-round-robin');

    // ip-hash affinity: same key always lands on the same edge node; multiple keys spread
    setNodeHealth('edge-node-2', false, 'edge');
    expect(selectNode(undefined, 'client-alpha', 'edge').id).toBe('edge-node-1');
    setNodeHealth('edge-node-2', true, 'edge');
    const affinityHits = new Map<string, Set<string>>();
    for (const key of ['10.0.0.1', '10.0.0.2', '10.0.0.3', '10.0.0.4', '10.0.0.5', '10.0.0.6', '10.0.0.7', '10.0.0.8']) {
      const chosen = new Set<string>();
      for (let i = 0; i < 5; i++) chosen.add(selectNode(undefined, key, 'edge').id);
      expect(chosen.size).toBe(1);
      affinityHits.set(key, chosen);
    }
    expect(new Set([...affinityHits.values()].map((s) => [...s][0])).size).toBeGreaterThanOrEqual(2);

    // Weighted round-robin honours smooth weights for the worker pool
    setNodeWeight('worker-node-1', 3, 'worker');
    setNodeWeight('worker-node-2', 1, 'worker');
    const weightHits: Record<string, number> = { 'worker-node-1': 0, 'worker-node-2': 0 };
    for (let i = 0; i < 8; i++) {
      const id = await dispatch((node) => node.id, { poolId: 'worker' });
      weightHits[id] += 1;
    }
    expect(weightHits['worker-node-1']).toBe(6);
    expect(weightHits['worker-node-2']).toBe(2);
    expect(setNodeWeight('missing-node', 2)).toBeNull();
  });

  it('balances HTTP traffic through edge + primary layers and emits layered headers', async () => {
    resetLoadBalancer({ nodeCount: 3, edgeNodeCount: 2 });
    setLoadBalancerStrategy('power-of-two-choices', { poolId: 'primary' });
    const res = await request(app).get('/v1/modules');
    expect(res.status).toBe(200);
    expect(res.headers['x-lb-pool']).toBe('primary');
    expect(res.headers['x-lb-pools']).toBe('3');
    expect(res.headers['x-lb-node']).toMatch(/^lb-node-\d+$/);
    expect(res.headers['x-lb-edge-node']).toMatch(/^edge-node-\d+$/);
    expect(res.headers['x-lb-edge-strategy']).toBe('power-of-two-choices');
    expect(res.headers['x-lb-edge-active-nodes']).toBe('2');
    const status = getLoadBalancerStatus();
    expect(status.layers.edge.totalRequests).toBeGreaterThanOrEqual(1);
    expect(status.layers.primary.totalRequests).toBeGreaterThanOrEqual(1);
    expect(status.activeConnections).toBe(0);
    expect(status.layers.edge.activeConnections).toBe(0);
  });
});

describe('24/7 Security Self-Scanner', () => {
  beforeEach(() => {
    setSelfScannerApp(app);
    setSelfScanProbeOverrides(null);
    stopSelfScannerLoop();
  });

  afterEach(() => {
    setSelfScannerApp(app);
    setSelfScanProbeOverrides(null);
    stopSelfScannerLoop();
  });

  it('starts secure on clean dev/test boot and validates all 7 self-audit checks including Express 5 route-rbac', async () => {
    const report = await runSelfScan({ trigger: 'startup' });
    expect(report.findings.filter((f) => f.severity !== 'info')).toEqual([]);
    expect(report.checksRun).toBe(7);
    expect(report.checksPassed).toBe(7);
    expect(report.status).toBe('secure');
    expect(report.score).toBe(100);
    expect(report.findings.every((f) => f.severity === 'info')).toBe(true);
    expect(report.processSummary).toContain('7 self-audit checks');
  });

  it('detects seeded vulnerabilities, redacts secrets, logs to SIEM, and clears upon remediation', async () => {
    const syntheticSig = randomBytes(18).toString('base64url');
    const syntheticJwt = [
      Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url'),
      Buffer.from(JSON.stringify({ sub: 'probe-redact-subject' })).toString('base64url'),
      syntheticSig,
    ].join('.');
    const syntheticSecret = `test_secret_${randomBytes(10).toString('hex')}`;

    const unregister = registerSelfScanProbe('test-seeded-probe', () => [
      {
        id: '',
        checkId: 'seeded-vuln-probe',
        category: 'seeded-vuln-probe',
        severity: 'high',
        title: `Seeded debug credential leak Bearer ${syntheticJwt}`,
        evidence: `Token leaked in probe: JWT_SECRET=${syntheticSecret}`,
        remediation: 'Remove debug endpoint and rotate token.',
        status: 'open',
        detectedAt: new Date().toISOString(),
      },
    ]);

    setSelfScanProbeOverrides({
      weakSecret: true,
      wildcardCors: true,
      disableCsp: true,
      exposeUnauthedRoute: 'GET /v1/debug/internal-dump',
    });

    const vulnerableReport = await runSelfScan({ trigger: 'manual' });
    expect(vulnerableReport.status).toBe('vulnerable');
    expect(vulnerableReport.score).toBeLessThan(70);
    expect(vulnerableReport.findings.some((f) => f.category === 'auth-secrets' && f.severity === 'critical')).toBe(true);
    expect(vulnerableReport.findings.some((f) => f.category === 'cors-origin' && f.severity === 'critical')).toBe(true);
    expect(vulnerableReport.findings.some((f) => f.category === 'headers-csp' && f.severity === 'high')).toBe(true);
    expect(vulnerableReport.findings.some((f) => f.category === 'route-rbac' && f.severity === 'critical')).toBe(true);
    expect(vulnerableReport.findings.some((f) => f.category === 'seeded-vuln-probe')).toBe(true);

    // Ensure secret values are redacted
    const joinedText = vulnerableReport.findings.map((f) => `${f.title} ${f.evidence}`).join(' ');
    expect(joinedText).not.toContain(syntheticSecret);
    expect(joinedText).not.toContain(syntheticSig);
    expect(joinedText).toContain('[REDACTED]');

    // Verify SIEM logged the detection
    const siem = getSiemEvents(undefined, 20);
    expect(siem.some((e) => e.event === 'self_scan_vulnerability_detected')).toBe(true);

    // Remediate seeded vulnerabilities and verify return to secure posture
    unregister();
    setSelfScanProbeOverrides(null);
    const remediatedReport = await runSelfScan({ trigger: 'manual' });
    expect(remediatedReport.status).toBe('secure');
    expect(remediatedReport.score).toBe(100);
    expect(getSiemEvents(undefined, 20).some((e) => e.event === 'self_scan_remediated')).toBe(true);
  });

  it('flags an unauthenticated non-allowlisted /v1/* route via Express 5 router stack introspection', async () => {
    const tempApp = express();
    tempApp.disable('x-powered-by');
    tempApp.get('/v1/insecure-leak', (_req, res) => res.json({ leaked: true }));
    setSelfScannerApp(tempApp);

    const report = await runSelfScan({ trigger: 'manual' });
    expect(report.status).toBe('vulnerable');
    expect(
      report.findings.some(
        (f) => f.category === 'route-rbac' && f.title.includes('/v1/insecure-leak')
      )
    ).toBe(true);
  });

  it('caps scan history at MAX_SCAN_HISTORY = 30 and supports periodic loop start/pause/resume/stop', async () => {
    for (let i = 0; i < MAX_SCAN_HISTORY + 5; i++) {
      await runSelfScan({ trigger: 'scheduled' });
    }
    expect(getSelfScanStatus().history.length).toBe(MAX_SCAN_HISTORY);

    const initialLen = getSelfScanStatus().lastScan?.scanId;
    startSelfScannerLoop(60);
    await new Promise((r) => setTimeout(r, 150));
    const afterStartId = getSelfScanStatus().lastScan?.scanId;
    expect(afterStartId).toBeDefined();
    expect(afterStartId).not.toBe(initialLen);

    pauseSelfScanner();
    expect(getSelfScanStatus().enabled).toBe(false);
    const pausedId = getSelfScanStatus().lastScan?.scanId;
    await new Promise((r) => setTimeout(r, 140));
    expect(getSelfScanStatus().lastScan?.scanId).toBe(pausedId);

    resumeSelfScanner(60);
    expect(getSelfScanStatus().enabled).toBe(true);
    await new Promise((r) => setTimeout(r, 140));
    expect(getSelfScanStatus().lastScan?.scanId).not.toBe(pausedId);

    stopSelfScannerLoop();
    expect(getSelfScanStatus().enabled).toBe(false);
  });
});

describe('/v1/ops/* InfraOps RBAC & Zod Validation Routes', () => {
  beforeEach(() => {
    resetLoadBalancer();
    setSelfScannerApp(app);
    setSelfScanProbeOverrides(null);
    stopSelfScannerLoop();
  });

  it('enforces authentication and scan:run RBAC across /v1/ops/load-balancer/* and /v1/ops/self-scan/*', async () => {
    const org = await createOrg('infraops-test-org');

    // Unauthenticated -> 401
    expect((await request(app).get('/v1/ops/load-balancer/status')).status).toBe(401);
    expect((await request(app).post('/v1/ops/load-balancer/config').send({ strategy: 'round-robin' })).status).toBe(401);
    expect((await request(app).get('/v1/ops/self-scan/status')).status).toBe(401);
    expect((await request(app).post('/v1/ops/self-scan/run').send({})).status).toBe(401);
    expect((await request(app).post('/v1/ops/self-scan/toggle').send({ enabled: true })).status).toBe(401);

    // Viewer -> 200 on GET status routes, 403 on mutation routes requiring scan:run
    const viewer = authHeader('Viewer', org.id);
    expect((await request(app).get('/v1/ops/load-balancer/status').set('Authorization', viewer)).status).toBe(200);
    expect((await request(app).get('/v1/ops/self-scan/status').set('Authorization', viewer)).status).toBe(200);
    expect(
      (await request(app).post('/v1/ops/load-balancer/config').set('Authorization', viewer).send({ strategy: 'round-robin' })).status
    ).toBe(403);
    expect(
      (await request(app).post('/v1/ops/self-scan/run').set('Authorization', viewer).send({})).status
    ).toBe(403);
    expect(
      (await request(app).post('/v1/ops/self-scan/toggle').set('Authorization', viewer).send({ enabled: false })).status
    ).toBe(403);

    // Analyst -> 400 on invalid Zod payloads, 404 on unknown nodeId, 200 on valid operations
    const analyst = authHeader('Analyst', org.id);
    expect(
      (await request(app).post('/v1/ops/load-balancer/config').set('Authorization', analyst).send({})).status
    ).toBe(400);
    expect(
      (
        await request(app)
          .post('/v1/ops/load-balancer/config')
          .set('Authorization', analyst)
          .send({ strategy: 'invalid-algo' })
      ).status
    ).toBe(400);
    expect(
      (
        await request(app)
          .post('/v1/ops/load-balancer/config')
          .set('Authorization', analyst)
          .send({ nodeHealth: { nodeId: 'lb-node-999', healthy: false } })
      ).status
    ).toBe(404);

    const cfgRes = await request(app)
      .post('/v1/ops/load-balancer/config')
      .set('Authorization', analyst)
      .send({ strategy: 'round-robin', nodeHealth: { nodeId: 'lb-node-2', healthy: false } });
    expect(cfgRes.status).toBe(200);
    expect(cfgRes.body.strategy).toBe('round-robin');
    expect(cfgRes.body.nodes.find((n: { id: string }) => n.id === 'lb-node-2')?.status).toBe('open-circuit');

    // Layered pool configuration: edge strategy + worker node weight + validation
    expect(
      (
        await request(app)
          .post('/v1/ops/load-balancer/config')
          .set('Authorization', analyst)
          .send({ strategy: 'ip-hash', poolId: 'edge' })
      ).status
    ).toBe(200);
    const edgeCfg = await request(app)
      .post('/v1/ops/load-balancer/config')
      .set('Authorization', analyst)
      .send({ poolId: 'worker', nodeWeight: { nodeId: 'worker-node-1', weight: 4 } });
    expect(edgeCfg.status).toBe(200);
    expect(edgeCfg.body.layers.edge.strategy).toBe('ip-hash');
    expect(edgeCfg.body.layers.worker.nodes.find((n: { id: string }) => n.id === 'worker-node-1')?.weight).toBe(4);
    expect(
      (
        await request(app)
          .post('/v1/ops/load-balancer/config')
          .set('Authorization', analyst)
          .send({ strategy: 'weighted-round-robin', poolId: 'unknown-pool' })
      ).status
    ).toBe(400);
    expect(
      (
        await request(app)
          .post('/v1/ops/load-balancer/config')
          .set('Authorization', analyst)
          .send({ nodeWeight: { nodeId: 'lb-node-1', weight: 0 } })
      ).status
    ).toBe(400);
    expect(
      (
        await request(app)
          .post('/v1/ops/load-balancer/config')
          .set('Authorization', analyst)
          .send({ poolId: 'edge', nodeHealth: { nodeId: 'edge-node-999', healthy: false } })
      ).status
    ).toBe(404);

    const scanRes = await request(app)
      .post('/v1/ops/self-scan/run')
      .set('Authorization', analyst)
      .send({});
    expect(scanRes.status).toBe(200);
    expect(scanRes.body.status).toBe('secure');
    expect(scanRes.body.checksRun).toBe(7);

    expect(
      (
        await request(app)
          .post('/v1/ops/self-scan/toggle')
          .set('Authorization', analyst)
          .send({ enabled: 'yes' })
      ).status
    ).toBe(400);

    const pauseRes = await request(app)
      .post('/v1/ops/self-scan/toggle')
      .set('Authorization', analyst)
      .send({ enabled: false });
    expect(pauseRes.status).toBe(200);
    expect(pauseRes.body.enabled).toBe(false);

    const resumeRes = await request(app)
      .post('/v1/ops/self-scan/toggle')
      .set('Authorization', analyst)
      .send({ enabled: true, intervalMs: 30_000 });
    expect(resumeRes.status).toBe(200);
    expect(resumeRes.body.enabled).toBe(true);
    expect(resumeRes.body.intervalMs).toBe(30_000);

    stopSelfScannerLoop();
  });
});
