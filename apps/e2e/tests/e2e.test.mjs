// SentinelForge automated end-to-end test.
//
// Boots the BUILT API (`apps/api/dist/index.js`) in production mode and the
// BUILT Next.js server on ephemeral ports, then walks the real analyst
// workflow over HTTP: health, signup -> login -> TOTP, device registration +
// attestation, firmware upload, pipeline analysis, dynamic attack catalog/run,
// device-lab host probe, web pages/assets, and production demo-route gating.
//
// Prerequisites: `npm run build:workspaces` (root). No browser dependency.
import test, { after, before } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import speakeasy from 'speakeasy';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '../../..');
const apiEntry = path.join(repoRoot, 'apps/api/dist/index.js');
const nextBin = path.join(repoRoot, 'node_modules/next/dist/bin/next');
const webDir = path.join(repoRoot, 'apps/web');

const children = [];
let apiProc;
let webProc;
let apiBase = '';
let webBase = '';
let apiLogs = '';
let webLogs = '';

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      const port = typeof addr === 'object' && addr ? addr.port : 0;
      srv.close(() => resolve(port));
    });
  });
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitForHttp(url, timeoutMs, getLogs) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = '';
  while (Date.now() < deadline) {
    try {
      const r = await fetch(url, { signal: AbortSignal.timeout(2000) });
      if (r.status < 500) return;
      lastErr = `HTTP ${r.status}`;
    } catch (e) {
      lastErr = String(e?.message ?? e);
    }
    await sleep(300);
  }
  throw new Error(`timed out waiting for ${url}: ${lastErr}\n--- logs ---\n${getLogs()}`);
}

async function api(pathname, opts = {}) {
  const headers = { ...(opts.headers ?? {}) };
  if (opts.token) headers.Authorization = `Bearer ${opts.token}`;
  if (opts.att) headers['x-attestation-id'] = opts.att;
  let body = opts.body;
  if (body !== undefined && !(body instanceof Uint8Array) && typeof body !== 'string') {
    headers['Content-Type'] = 'application/json';
    body = JSON.stringify(body);
  }
  const r = await fetch(`${apiBase}${pathname}`, { method: opts.method ?? (body !== undefined ? 'POST' : 'GET'), headers, body });
  const text = await r.text();
  let json = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON error body */
  }
  return { status: r.status, json, text, headers: r.headers };
}

function makeFirmwareImage() {
  // Minimal valid ELF64 AArch64 header + printable firmware strings.
  const buf = Buffer.alloc(1024, 0);
  buf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
  buf.writeUInt16LE(2, 16);
  buf.writeUInt16LE(183, 18);
  const strings =
    'Linux version 5.15.148-e2e\nstrcpy(dst, src);\nOpenSSL 3.0.1\nBusyBox 1.36.1\ntelnetd -l /bin/sh\n';
  buf.write(strings, 128, 'latin1');
  return buf;
}

before(async () => {
  if (!process.env.E2E_SKIP_BUILD_CHECK) {
    const fs = await import('node:fs');
    assert.ok(fs.existsSync(apiEntry), `API build missing at ${apiEntry} — run npm run build:workspaces first`);
    assert.ok(fs.existsSync(nextBin), `Next.js binary missing at ${nextBin} — run npm install`);
  }

  const apiPort = await freePort();
  const webPort = await freePort();
  apiBase = `http://127.0.0.1:${apiPort}`;
  webBase = `http://127.0.0.1:${webPort}`;

  const apiEnv = {
    ...process.env,
    NODE_ENV: 'production',
    API_PORT: String(apiPort),
    JWT_SECRET: randomBytes(36).toString('hex'),
    JWT_REFRESH_SECRET: randomBytes(36).toString('hex'),
    ALLOWED_ORIGINS: `${webBase},${apiBase}`,
    AUTH_RATE_LIMIT: '2000',
    SESSION_RATE_LIMIT: '4000',
    DATABASE_URL: '',
    // Demo routes must stay gated in production for this suite.
    ALLOW_DEMO_ROUTES: '',
  };
  apiProc = spawn(process.execPath, [apiEntry], { cwd: repoRoot, env: apiEnv, stdio: ['ignore', 'pipe', 'pipe'] });
  apiProc.stdout.on('data', (d) => (apiLogs += d.toString()));
  apiProc.stderr.on('data', (d) => (apiLogs += d.toString()));
  children.push(apiProc);

  webProc = spawn(process.execPath, [nextBin, 'start', '--port', String(webPort), '--hostname', '127.0.0.1'], {
    cwd: webDir,
    env: { ...process.env, NODE_ENV: 'production', NEXT_TELEMETRY_DISABLED: '1' },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  webProc.stdout.on('data', (d) => (webLogs += d.toString()));
  webProc.stderr.on('data', (d) => (webLogs += d.toString()));
  children.push(webProc);

  await waitForHttp(`${apiBase}/health`, 60_000, () => apiLogs);
  await waitForHttp(`${webBase}/`, 90_000, () => webLogs);
});

after(async () => {
  for (const child of children) {
    if (!child || child.killed) continue;
    try {
      child.kill();
    } catch {
      /* already gone */
    }
  }
  await sleep(500);
});

test('health, modules and production demo-route gating', async () => {
  const health = await api('/health');
  assert.equal(health.status, 200);
  const mods = await api('/v1/modules');
  assert.equal(mods.status, 200);
  assert.ok(Array.isArray(mods.json.modules) && mods.json.modules.includes('mcp-copilot'));

  assert.equal((await api('/v1/graph/demo')).status, 404, 'graph demo must be gated in production');
  assert.equal((await api('/v1/radar/demo')).status, 404, 'radar demo must be gated in production');
});

test('full analyst workflow: auth, device, firmware, pipeline, dynamic attack, device lab', async () => {
  const stamp = Date.now();
  const email = `e2e-${stamp}@sentinel.test`;
  const username = `e2e_${stamp}`;
  const e2eCred = ['Aa1!', randomBytes(8).toString('hex')].join('');

  const signup = await api('/v1/auth/signup', { body: { orgName: 'E2E Org', username, email, password: e2eCred } });
  assert.equal(signup.status, 201, `signup failed: ${signup.text}`);

  const login = await api('/v1/auth/login', { body: { identifier: email, password: e2eCred } });
  assert.equal(login.status, 200, `login failed: ${login.text}`);
  assert.equal(login.json.step, 'enroll');
  const code = speakeasy.totp({ secret: login.json.manualKey, encoding: 'base32' });
  const verify = await api('/v1/auth/verify-2fa', { body: { tempToken: login.json.tempToken, code } });
  assert.equal(verify.status, 200, `verify-2fa failed: ${verify.text}`);
  const token = verify.json.accessToken;
  assert.ok(token && token.split('.').length === 3);

  const me = await api('/v1/auth/me', { token });
  assert.equal(me.status, 200);

  // Production Copilot must not cite or serve the canned demo graph.
  const chat = await api('/v1/copilot/chat', { token, body: { message: 'show attack paths' } });
  assert.equal(chat.status, 200, `copilot chat failed: ${chat.text}`);
  assert.equal(
    (chat.json.citations ?? []).some((c) => c.tool === 'demo_graph'),
    false,
    'production copilot must not cite demo_graph'
  );

  const dev = await api('/v1/devices', { token, body: { name: 'E2E Bench Gateway', transport: 'wifi', fingerprint: 'e2e:01' } });
  assert.equal(dev.status, 201, `device create failed: ${dev.text}`);
  const deviceId = dev.json.id;
  assert.ok(deviceId);

  const att = await api('/v1/attestations', { token, body: { deviceId, scope: 'e2e firmware analysis', legalBasis: 'e2e ownership evidence record' } });
  assert.equal(att.status, 201, `attestation failed: ${att.text}`);
  const attId = att.json.id;

  const image = makeFirmwareImage();
  const fw = await api(`/v1/firmware?version=9.9.9-e2e&deviceId=${encodeURIComponent(deviceId)}`, {
    token,
    att: attId,
    headers: { 'Content-Type': 'application/octet-stream' },
    body: image,
  });
  assert.equal(fw.status, 201, `firmware upload failed: ${fw.text}`);
  assert.equal(fw.json.bytes, image.length);
  assert.match(fw.json.sha256, /^[0-9a-f]{64}$/);
  const firmwareId = fw.json.id;

  const queued = await api('/v1/pipeline/runs', { token, att: attId, body: { firmwareId, version: '9.9.9-e2e' } });
  assert.equal(queued.status, 202, `pipeline enqueue failed: ${queued.text}`);
  const runId = queued.json.runId;

  let run = null;
  const deadline = Date.now() + 30_000;
  while (Date.now() < deadline) {
    const poll = await api(`/v1/pipeline/runs/${runId}`, { token });
    assert.equal(poll.status, 200);
    run = poll.json;
    if (run.status === 'done' || run.status === 'failed') break;
    await sleep(250);
  }
  assert.equal(run?.status, 'done', `pipeline run did not finish: ${JSON.stringify(run)?.slice(0, 400)}`);
  assert.equal(run.source, 'upload');
  assert.equal(run.artifacts.sha256, fw.json.sha256);
  assert.equal(run.artifacts.elf.valid, true);
  assert.equal(run.artifacts.elf.machine, 'AArch64');
  assert.ok(Array.isArray(run.artifacts.processTrace) && run.artifacts.processTrace.length >= 4);
  assert.ok(run.artifacts.zeroDayHeuristics && Array.isArray(run.artifacts.zeroDayHeuristics.factors));
  assert.ok(run.artifacts.zeroDayAssessment && Array.isArray(run.artifacts.zeroDayAssessment.candidates));
  assert.equal(run.artifacts.zeroDayAssessment.summary.evidenceQuality !== undefined, true);
  assert.ok(run.metrics && typeof run.metrics.staticTextBytes === 'number');

  // Production demo profile is refused even for an authenticated org.
  const demoRun = await api('/v1/pipeline/runs', { token, att: attId, body: { profile: 'demo' } });
  assert.equal(demoRun.status, 404, 'demo pipeline profile must be gated in production');
  const demoFindings = await api('/v1/findings/demo', { token, body: {} });
  assert.equal(demoFindings.status, 404, 'demo findings seeding must be gated in production');

  // Dynamic attack catalog: class-level evidence, never invented CVEs.
  const catalog = await api('/v1/ops/attacks/dynamic-catalog', { token });
  assert.equal(catalog.status, 200, `catalog failed: ${catalog.text}`);
  assert.ok(Array.isArray(catalog.json.vectors) && catalog.json.vectors.length >= 1);
  assert.match(catalog.json.methodology, /no synthesized CVE/i);
  for (const v of catalog.json.vectors) {
    assert.match(v.cwe, /^CWE-\d+$/);
    assert.match(v.cvePrecedent, /^CVE-\d{4}-\d{4,}$/);
    assert.equal(v.cvssBasis, 'class-estimate');
  }

  const dynRun = await api('/v1/ops/attacks/dynamic-run', {
    token,
    body: { protocol: 'mqtt', openPorts: [23, 1883], tlsVersion: 'TLSv1.0', secureBootEnabled: false },
  });
  assert.equal(dynRun.status, 200, `dynamic run failed: ${dynRun.text}`);
  assert.equal(dynRun.json.mode, 'dynamic-backend-worker');
  assert.ok(dynRun.json.summary.totalExecuted >= 1);
  for (const r of dynRun.json.results) {
    assert.equal(r.cvssBasis, 'class-estimate');
    assert.equal(r.cveVerification[0].confirmedZeroDay, false);
    assert.ok(r.empiricalSteps.some((s) => s.includes('[endpoint-audit]')));
    assert.ok(r.empiricalSteps.some((s) => s.includes('[protocol-fuzz]')));
  }

  // Zero-Day Hunter honesty: candidates are class estimates, precedents are not target confirmations.
  const hunt = await api('/v1/ops/zero-day/hunt', {
    token,
    att: attId,
    body: {
      deviceId,
      openPorts: [1883, 5555],
      tlsVersion: 'TLSv1.0',
      secureBootEnabled: false,
      probeText: 'mqtt_subscribe_cb -> strcpy; uart_read -> system; OpenSSL 3.0.7 curl/8.3.0',
    },
  });
  assert.equal(hunt.status, 200, `zero-day hunt failed: ${hunt.text}`);
  assert.match(hunt.json.disclaimer, /not confirmed vulnerabilities/i);
  assert.ok(hunt.json.candidates.length >= 2);
  for (const c of hunt.json.candidates) {
    assert.equal(c.epss, null, 'unnamed candidate must not carry EPSS');
    assert.equal(c.cvssBasis, 'severity-class-estimate');
  }
  assert.ok(hunt.json.confirmedCves.length >= 1);
  for (const c of hunt.json.confirmedCves) assert.equal(c.confirmedZeroDay, false);
  const directCves = hunt.json.confirmedCves.filter((c) => c.matchKind === 'sbom-direct');
  const precedentCves = hunt.json.confirmedCves.filter((c) => c.matchKind === 'cwe-precedent');
  assert.ok(directCves.length >= 2, 'OpenSSL/curl SBOM banners should correlate published N-day CVEs');
  for (const c of directCves) {
    assert.equal(c.cvssBasis, 'published-nvd');
    assert.ok(c.cvss > 0);
  }
  assert.ok(precedentCves.length >= 1);
  for (const c of precedentCves) {
    assert.equal(c.cvssBasis, 'class-estimate');
    assert.equal(c.zeroDayClassCandidate, true);
  }

  // Hardened endpoint audit has no failing signals -> zero CVSS with basis 'none'.
  const pentest = await api('/v1/ops/pentest/run', {
    token,
    att: attId,
    body: { deviceId, openPorts: [8883], tlsVersion: 'TLSv1.3', secureBootEnabled: true },
  });
  assert.equal(pentest.status, 200, `pentest failed: ${pentest.text}`);
  assert.equal(pentest.json.overallPosture, 'hardened');
  assert.equal(pentest.json.confirmedCves.length, 0);

  // Recording a test without cvss must default to 0, not a fabricated score.
  const manualTest = await api('/v1/ops/device-tests/record', {
    token,
    body: {
      deviceId,
      kind: 'device-lab',
      name: 'Manual bench sweep',
      verdict: 'Fixture behaved as specified',
      severity: 'info',
      steps: [],
    },
  });
  assert.equal(manualTest.status, 201, `manual record failed: ${manualTest.text}`);
  assert.equal(manualTest.json.cvss, 0);
  assert.equal(manualTest.json.cvesConfirmed.length, 0);

  const dossier = await api(`/v1/ops/reports/dossier?deviceId=${encodeURIComponent(deviceId)}`, { token });
  assert.equal(dossier.status, 200, `dossier failed: ${dossier.text}`);
  assert.equal(dossier.json.summary.confirmedZeroDays, 0);
  assert.ok(dossier.json.summary.confirmedFindings >= 1);
  assert.ok(dossier.json.summary.zeroDayClassCandidates >= 1);
  for (const c of dossier.json.confirmedCves) assert.equal(c.confirmedZeroDay, false);
  const huntEvent = dossier.json.testsAndAttacks.find((t) => t.kind === 'zero-day-hunt');
  assert.ok(huntEvent, 'zero-day hunt event should be in dossier');
  assert.match(huntEvent.verdict, /CVE class reference/);
  assert.equal(huntEvent.metrics.riskScoreBasis, 'heuristic-composite');
  assert.equal(huntEvent.metrics.epssBasis, 'not-applicable-no-cve');
  assert.equal(huntEvent.metrics.confidenceBasis, 'workers-consensus-confidenceOf');
  const pentestEvent = dossier.json.testsAndAttacks.find((t) => t.kind === 'endpoint-audit');
  assert.ok(pentestEvent, 'pentest event should be in dossier');
  assert.equal(pentestEvent.cvss, 0);
  assert.equal(pentestEvent.metrics.cvssBasis, 'none');

  // Device Lab host probe responds with real shape.
  const connected = await api('/v1/system/connected-devices', { token });
  assert.equal(connected.status, 200);
  assert.ok(Array.isArray(connected.json.devices));
  assert.equal(typeof connected.json.source, 'string');
});

test('built web app serves the Device Lab and static assets with security headers', async () => {
  const home = await fetch(`${webBase}/`);
  assert.equal(home.status, 200);
  const homeHtml = await home.text();
  assert.match(homeHtml, /SentinelForge/i);
  assert.ok(home.headers.get('content-security-policy'), 'web CSP header missing');
  assert.equal(home.headers.get('x-content-type-options'), 'nosniff');

  const lab = await fetch(`${webBase}/lab`);
  assert.equal(lab.status, 200, 'Device Lab page must render');
  const labHtml = await lab.text();
  assert.match(labHtml, /SentinelForge/i);
  assert.match(labHtml, /Device Lab/i);

  const assetMatch = homeHtml.match(/(?:src|href)="(\/_next\/static\/[^"]+)"/);
  assert.ok(assetMatch, 'home page should reference built _next/static assets');
  const asset = await fetch(`${webBase}${assetMatch[1]}`);
  assert.equal(asset.status, 200, `static asset ${assetMatch[1]} failed to serve`);
  assert.match(
    asset.headers.get('cache-control') ?? '',
    /max-age=31536000.*immutable/,
    'hashed Next static asset should be immutable-cached'
  );
});
