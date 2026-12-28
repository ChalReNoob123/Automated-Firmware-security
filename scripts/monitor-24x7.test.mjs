import test from 'node:test';
import assert from 'node:assert/strict';
import {
  auditResponseHeaders,
  computePostureScore,
  createFindingStore,
  createMonitorServer,
  isValidWebhookUrl,
  redactSecret,
  scanSourceText,
  timingSafeTokenEqual,
} from './monitor-24x7.mjs';

test('auditResponseHeaders flags missing CSP, X-Powered-By, wildcard CORS+creds & memory fallback', () => {
  const findings = auditResponseHeaders(
    'https://app.example/v1/reports-store/status',
    200,
    {
      'content-type': 'text/html; charset=utf-8',
      'x-powered-by': 'Express',
      'access-control-allow-origin': '*',
      'access-control-allow-credentials': 'true',
    },
    1500,
    JSON.stringify({ backend: 'memory' }),
  );
  const ids = new Set(findings.map((f) => f.checkId));
  assert.ok(ids.has('missing-hsts'));
  assert.ok(ids.has('missing-nosniff'));
  assert.ok(ids.has('missing-csp'));
  assert.ok(ids.has('x-powered-by-leak'));
  assert.ok(ids.has('cors-wildcard-creds'));
  assert.ok(ids.has('latency-elevated'));
  assert.ok(ids.has('persistence-memory-fallback'));
});

test('scanSourceText detects risky sinks and redacts synthetic secrets without leaking raw values', () => {
  const fakeAws = 'AK' + 'IAIOSFODNN7EXAMPLE';
  const sample = [
    `const k = "${fakeAws}";`,
    'const agent = { rejectUnauthorized: false };',
    'eval(userInput);',
  ].join('\n');
  const findings = scanSourceText('apps/demo/sample.ts', sample);
  const ids = new Set(findings.map((f) => f.checkId));
  assert.ok(ids.has('static-aws-access-key'));
  assert.ok(ids.has('static-tls-verify-disabled'));
  assert.ok(ids.has('static-dynamic-eval'));
  const secretFinding = findings.find((f) => f.checkId === 'static-aws-access-key');
  assert.ok(secretFinding);
  assert.ok(!secretFinding.evidence.includes(fakeAws));
  assert.ok(secretFinding.evidence.includes('[redacted:'));
});

test('finding store deduplicates repeated findings and auto-resolves fixed checks', () => {
  const store = createFindingStore();
  const f = {
    id: 'abc123',
    domain: 'endpoint',
    checkId: 'missing-csp',
    target: 'https://example.com',
    severity: 'high',
    title: 'Missing CSP',
    evidence: 'absent',
    remediation: 'add CSP',
  };
  const first = store.applyDomainSweep('endpoint', [f]);
  assert.equal(first.newlyOpened.length, 1);
  assert.equal(store.list()[0].status, 'open');

  const second = store.applyDomainSweep('endpoint', [f]);
  assert.equal(second.newlyOpened.length, 0);
  assert.equal(store.list()[0].hits, 2);

  const third = store.applyDomainSweep('endpoint', []);
  assert.equal(third.resolved.length, 1);
  assert.equal(store.list()[0].status, 'resolved');

  const posture = computePostureScore(store.list());
  assert.equal(posture.score, 100);
  assert.equal(posture.grade, 'A+');
  assert.equal(posture.status, 'secure');
});

test('webhook SSRF guard, secret redaction & timingSafeTokenEqual behave safely', () => {
  assert.equal(isValidWebhookUrl('https://hooks.example/alert'), true);
  assert.equal(isValidWebhookUrl('http://127.0.0.1:9999/hook'), true);
  assert.equal(isValidWebhookUrl('http://169.254.169.254/latest'), false);
  assert.equal(isValidWebhookUrl('file:///etc/passwd'), false);
  assert.equal(timingSafeTokenEqual('alpha', 'alpha'), true);
  assert.equal(timingSafeTokenEqual('alpha', 'beta'), false);
  assert.match(redactSecret('supersecretvalue123'), /^supe\*\*\*\[redacted:19chars\]$/);
});

test('monitor HTTP server serves dashboard, /health, /status, /findings, and protects POST /scan', async () => {
  const monitor = createMonitorServer({
    targets: ['https://example.test'],
    token: 'test-token-value',
    persistLogs: false,
    probeFn: async (url) => ({
      url,
      ok: true,
      statusCode: 200,
      latencyMs: 42,
      tls: { daysRemaining: 75, validTo: '2027-03-01T00:00:00Z', issuer: 'Let\'s Encrypt' },
      checkedAt: new Date().toISOString(),
      findings: [],
    }),
    staticScanFn: () => ({
      scannedAt: new Date().toISOString(),
      durationMs: 3,
      filesScanned: 12,
      findings: [],
    }),
  });

  await new Promise((r) => monitor.server.listen(0, '127.0.0.1', r));
  const addr = monitor.server.address();
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const h = await fetch(`${base}/health`);
    assert.equal(h.status, 200);
    assert.equal((await h.json()).ok, true);

    const html = await fetch(`${base}/`);
    assert.equal(html.status, 200);
    assert.ok(html.headers.get('content-security-policy'));
    assert.match(await html.text(), /SentinelForge 24\/7 Deep Security Monitor/);

    const denied = await fetch(`${base}/scan`, { method: 'POST' });
    assert.equal(denied.status, 401);

    const ok = await fetch(`${base}/scan`, {
      method: 'POST',
      headers: { Authorization: 'Bearer test-token-value' },
    });
    assert.equal(ok.status, 200);
    const body = await ok.json();
    assert.equal(body.cycles, 1);
    assert.equal(body.posture.score, 100);
    assert.equal(body.staticAudit.filesScanned, 12);
  } finally {
    await monitor.stop();
  }
});
