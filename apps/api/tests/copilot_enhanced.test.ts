import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import request from 'supertest';
import { app } from '../src/app.js';
import { signAccess } from '../src/auth.js';
import { clearCveCacheForTest, setCveFetchForTest } from '../src/intel.js';
import { runSelfScan } from '../src/services/selfScanner.js';
import { createAttestation, createDevice, createOrg, createUser, hashPassword } from '../src/store.js';

const ALL_13_ROUTES = [
  '/',
  '/dashboard',
  '/intake',
  '/telemetry',
  '/devices',
  '/lab',
  '/emulator',
  '/attacks',
  '/audit',
  '/radar',
  '/reports',
  '/copilot',
  '/account',
] as const;

let orgId = '';
let analystToken = '';
let viewerToken = '';
let ownerUserId = '';
let deviceId = '';
let attestationId = '';

beforeAll(async () => {
  const org = await createOrg(`m3-copilot-org-${Date.now()}`);
  orgId = org.id;

  const pwHash = await hashPassword('StrongPass!2026');
  const analyst = await createUser({
    orgId,
    email: `analyst-${Date.now()}@sf.test`,
    username: `analyst_${Date.now()}`,
    passwordHash: pwHash,
    role: 'Analyst',
  });
  ownerUserId = analyst.id;
  analystToken = signAccess({ id: analyst.id, orgId, role: 'Analyst' }).token;

  const viewer = await createUser({
    orgId,
    email: `viewer-${Date.now()}@sf.test`,
    username: `viewer_${Date.now()}`,
    passwordHash: pwHash,
    role: 'Viewer',
  });
  viewerToken = signAccess({ id: viewer.id, orgId, role: 'Viewer' }).token;

  const dev = await createDevice({
    orgId,
    name: 'M3-Gateway-TestNode',
    transport: 'wifi',
    fingerprint: 'aa:bb:cc:dd:ee:03',
  });
  deviceId = dev.id;

  const att = await createAttestation({
    orgId,
    deviceId: dev.id,
    userId: ownerUserId,
    scope: 'full-firmware-test',
    legalBasis: 'Internal authorized security lab',
  });
  attestationId = att.id;
});

afterEach(() => {
  setCveFetchForTest(null);
  clearCveCacheForTest();
});

describe('M3 Copilot Interactive Help (all 13 routes & intent matching)', () => {
  it('returns all 13 application section guides on general help', async () => {
    const res = await request(app)
      .post('/v1/copilot/chat')
      .set('Authorization', `Bearer ${analystToken}`)
      .set('X-Forwarded-For', '10.90.1.1')
      .send({ message: 'help' });

    expect(res.status).toBe(200);
    expect(Array.isArray(res.body.helpSections)).toBe(true);
    const paths = (res.body.helpSections as { path: string }[]).map((s) => s.path);
    for (const route of ALL_13_ROUTES) {
      expect(paths).toContain(route);
    }
    for (const sec of res.body.helpSections as Array<Record<string, unknown>>) {
      expect(typeof sec.howToUse).toBe('string');
      expect(typeof sec.inputs).toBe('string');
      expect(typeof sec.outputs).toBe('string');
      expect(typeof sec.nextAction).toBe('string');
    }
  });

  it('matches targeted per-section intent queries accurately across all 13 routes', async () => {
    const cases: Array<{ message: string; expectedPath: string }> = [
      { message: 'help with forge overview', expectedPath: '/' },
      { message: 'how do I use operations dashboard', expectedPath: '/dashboard' },
      { message: 'help with firmware intake', expectedPath: '/intake' },
      { message: 'help with load balancer', expectedPath: '/telemetry' },
      { message: 'help with self scanner', expectedPath: '/telemetry' },
      { message: 'how do I use /devices', expectedPath: '/devices' },
      { message: 'help with device lab', expectedPath: '/lab' },
      { message: 'how do I use qemu emulator', expectedPath: '/emulator' },
      { message: 'how do I use attack sim', expectedPath: '/attacks' },
      { message: 'help with endpoint audit', expectedPath: '/audit' },
      { message: 'how do I use cve radar', expectedPath: '/radar' },
      { message: 'help with reports', expectedPath: '/reports' },
      { message: 'how do I use copilot', expectedPath: '/copilot' },
      { message: 'help with account mfa', expectedPath: '/account' },
    ];

    for (let i = 0; i < cases.length; i++) {
      const c = cases[i];
      const res = await request(app)
        .post('/v1/copilot/chat')
        .set('Authorization', `Bearer ${analystToken}`)
        .set('X-Forwarded-For', `10.90.2.${i + 1}`)
        .send({ message: c.message });

      expect(res.status, `query "${c.message}" failed`).toBe(200);
      expect(Array.isArray(res.body.helpSections)).toBe(true);
      expect(res.body.helpSections[0]?.path, `query "${c.message}" mapped wrong route`).toBe(c.expectedPath);
      expect(res.body.reply).toContain('Workflow:');
      expect(res.body.reply).toContain('Inputs:');
      expect(res.body.reply).toContain('Outputs:');
      expect(res.body.reply).toContain('Next Action:');
    }
  });
});

describe('M3 Copilot Automate Playbook (vulnerability-bug-zeroday-scan)', () => {
  const SAMPLE_VULN_INPUT = [
    'OpenSSL 1.1.1k',
    ['pass', 'word = "', 'ota_sample', '_fixture"'].join(''),
    'SSL_VERIFY_NONE',
    'init=/bin/sh console=ttyS0',
    'recv -> parse_cmd',
    'parse_cmd -> strcpy',
    'strcpy(buf, user_input);',
    'system(cmd_buf);',
    'malloc(count * elem_size);',
  ].join('\n');

  it('executes vulnerability-bug-zeroday-scan for Analyst+ without deviceId or attestation', async () => {
    const res = await request(app)
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${analystToken}`)
      .set('X-Forwarded-For', '10.90.3.1')
      .send({
        playbook: 'vulnerability-bug-zeroday-scan',
        firmwareInput: SAMPLE_VULN_INPUT,
        includeSelfScan: true,
      });

    expect(res.status).toBe(200);
    expect(res.body.playbook).toBe('vulnerability-bug-zeroday-scan');
    expect(typeof res.body.completedAt).toBe('string');
    expect(Array.isArray(res.body.steps)).toBe(true);
    expect(Array.isArray(res.body.citations)).toBe(true);
    expect(Array.isArray(res.body.discoveredIssues)).toBe(true);
    expect(Array.isArray(res.body.cveChecks)).toBe(true);
    expect(res.body.selfScanSummary).toBeTruthy();
    expect(typeof res.body.selfScanSummary.score).toBe('number');
    expect(res.body.summary).toContain('vulnerability-bug-zeroday-scan');

    const issues = res.body.discoveredIssues as Array<{
      classification: string;
      severity: string;
      cwe: string;
      title: string;
      evidence: string;
      exploitationMechanics: string;
      remediation: string;
    }>;
    const classes = new Set(issues.map((i) => i.classification));
    expect(classes.has('vulnerability')).toBe(true);
    expect(classes.has('bug')).toBe(true);
    expect(classes.has('zero-day-risk')).toBe(true);

    for (const issue of issues) {
      expect(['vulnerability', 'bug', 'zero-day-risk']).toContain(issue.classification);
      expect(['critical', 'high', 'medium', 'low']).toContain(issue.severity);
      expect(issue.cwe).toMatch(/^CWE-/);
      expect(issue.title.length).toBeGreaterThan(3);
      expect(issue.evidence.length).toBeGreaterThan(0);
      expect(issue.exploitationMechanics.length).toBeGreaterThan(10);
      expect(issue.remediation.length).toBeGreaterThan(10);
    }

    expect(res.body.cveChecks.length).toBeGreaterThan(0);
  });

  it('rejects Viewer role with 403 on vulnerability-bug-zeroday-scan', async () => {
    const res = await request(app)
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${viewerToken}`)
      .set('X-Forwarded-For', '10.90.3.2')
      .send({
        playbook: 'vulnerability-bug-zeroday-scan',
        probeText: 'strcpy(a, b);',
      });

    expect(res.status).toBe(403);
  });

  it('enforces hardware attestation when deviceId is explicitly provided and succeeds when attested', async () => {
    const denied = await request(app)
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${analystToken}`)
      .set('X-Forwarded-For', '10.90.3.3')
      .send({
        playbook: 'vulnerability-bug-zeroday-scan',
        deviceId,
        probeText: 'system(user_cmd);',
      });
    expect(denied.status).toBe(403);

    const allowed = await request(app)
      .post('/v1/copilot/automate')
      .set('Authorization', `Bearer ${analystToken}`)
      .set('x-attestation-id', attestationId)
      .set('X-Forwarded-For', '10.90.3.4')
      .send({
        playbook: 'vulnerability-bug-zeroday-scan',
        deviceId,
        probeText: 'system(user_cmd);',
        includeSelfScan: false,
      });
    expect(allowed.status).toBe(200);
    expect(allowed.body.selfScanSummary).toBeNull();
    expect(allowed.body.discoveredIssues.length).toBeGreaterThan(0);
  });
});

describe('M3 SecurityOps CVE Verification & Dossier platformSecurity', () => {
  it('verifies confirmed online CVE via mock fetch without route-level VITEST short-circuit', async () => {
    setCveFetchForTest(async (url) => {
      const parsed = new URL(typeof url === 'string' ? url : url instanceof URL ? url.toString() : url.url);
      expect(parsed.protocol).toBe('https:');
      expect(parsed.hostname).toBe('services.nvd.nist.gov');
      return new Response(
        JSON.stringify({
          totalResults: 1,
          vulnerabilities: [
            {
              cve: {
                published: '2024-03-29T17:15:00.000',
                descriptions: [{ lang: 'en', value: 'Malicious backdoor discovered in liblzma.' }],
                weaknesses: [{ description: [{ lang: 'en', value: 'CWE-506' }] }],
                metrics: {
                  cvssMetricV31: [
                    {
                      cvssData: {
                        baseScore: 10.0,
                        vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H',
                      },
                    },
                  ],
                },
              },
            },
          ],
        }),
        { status: 200, headers: { 'Content-Type': 'application/json' } },
      );
    });

    const res = await request(app)
      .post('/v1/ops/cve/verify')
      .set('Authorization', `Bearer ${analystToken}`)
      .send({ cveId: 'CVE-2024-3094' });

    expect(res.status).toBe(200);
    expect(res.body.cveId).toBe('CVE-2024-3094');
    expect(res.body.existsOnInternet).toBe(true);
    expect(res.body.source).toBe('nvd-live');
    expect(res.body.verificationStatus).toBe('verified-online');
    expect(res.body.inferredSeverity).toBe('CRITICAL');
    expect(res.body.inferredCvssScore).toBe(10.0);
    expect(res.body.publishedScore).toBe(10.0);
    expect(Array.isArray(res.body.conceptualExploitationSteps)).toBe(true);
    expect(res.body.conceptualExploitationSteps.length).toBe(4);
    expect(Array.isArray(res.body.remediationSteps)).toBe(true);
    expect(res.body.remediationSteps.length).toBeGreaterThanOrEqual(4);
    expect(typeof res.body.processExplanation).toBe('string');
  });

  it('returns conceptual exploitation & remediation steps when CVE returns 404 across registries', async () => {
    setCveFetchForTest(async () => new Response('Not Found', { status: 404 }));

    const res = await request(app)
      .post('/v1/ops/cve/verify')
      .set('Authorization', `Bearer ${analystToken}`)
      .send({
        cveId: 'CVE-2099-99991',
        cwe: 'CWE-120',
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
        description: 'Unbounded TLV stack overflow in custom bootloader packet parser',
      });

    expect(res.status).toBe(200);
    expect(res.body.existsOnInternet).toBe(false);
    expect(res.body.verificationStatus).toBe('not-found-online');
    expect(res.body.effectiveCwe).toBe('CWE-120');
    expect(['CRITICAL', 'HIGH']).toContain(res.body.inferredSeverity);
    expect(res.body.inferredCvssScore).toBeGreaterThanOrEqual(8.0);
    expect(res.body.conceptualExploitationSteps).toHaveLength(4);
    expect(res.body.remediationSteps.length).toBeGreaterThanOrEqual(4);
    expect(res.body.processExplanation).toContain('no published entry');
  });

  it('handles offline network failure gracefully with offline-fallback status and structured guidance', async () => {
    setCveFetchForTest(async () => {
      throw new Error('ECONNREFUSED upstream unreachable');
    });

    const res = await request(app)
      .post('/v1/ops/cve/verify')
      .set('Authorization', `Bearer ${analystToken}`)
      .send({
        cveId: 'CVE-2025-12345',
        cwe: 'CWE-78',
        description: 'Command injection in CGI handler',
      });

    expect(res.status).toBe(200);
    expect(res.body.existsOnInternet).toBeNull();
    expect(res.body.source).toBe('offline-fallback');
    expect(res.body.verificationStatus).toBe('offline-fallback');
    expect(res.body.conceptualExploitationSteps).toHaveLength(4);
    expect(res.body.remediationSteps.length).toBeGreaterThanOrEqual(4);
    expect(res.body.processExplanation).toContain('offline fallback');
  });

  it('uses deterministic Vitest fallback for known CVE years when no fetch mock is set', async () => {
    setCveFetchForTest(null);
    clearCveCacheForTest();

    const res = await request(app)
      .post('/v1/ops/cve/verify')
      .set('Authorization', `Bearer ${analystToken}`)
      .send({ cveId: 'CVE-2020-11896', cwe: 'CWE-120' });

    expect(res.status).toBe(200);
    expect(res.body.cveId).toBe('CVE-2020-11896');
    expect(res.body.existsOnInternet).toBe(true);
    expect(res.body.source).toBe('offline-fallback');
    expect(res.body.publishedScore).toBe(8.6);
    expect(res.body.verificationStatus).toBe('verified-online');
  });

  it('includes platformSecurity (selfScan & loadBalancer) in GET /v1/ops/reports/dossier', async () => {
    await runSelfScan({ trigger: 'manual' });

    const res = await request(app)
      .get('/v1/ops/reports/dossier')
      .set('Authorization', `Bearer ${analystToken}`);

    expect(res.status).toBe(200);
    expect(res.body.summary).toBeTruthy();
    expect(Array.isArray(res.body.confirmedCves)).toBe(true);
    expect(Array.isArray(res.body.testsAndAttacks)).toBe(true);
    expect(Array.isArray(res.body.findings)).toBe(true);
    expect(res.body.platformSecurity).toBeTruthy();
    expect(res.body.platformSecurity.selfScan).toBeTruthy();
    expect(typeof res.body.platformSecurity.selfScan.score).toBe('number');
    expect(res.body.platformSecurity.loadBalancer).toBeTruthy();
    expect(Array.isArray(res.body.platformSecurity.loadBalancer.nodes)).toBe(true);
  });
});
