import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { SCENARIOS } from '../app/attacks/scenarios.ts';
import {
  clearSimRuns,
  getSimRuns,
  MAX_SIM_RUNS,
  recordSimRun,
  subscribeSimRuns,
} from '../app/lib/simSessionStore.ts';
import { HELP_GUIDES } from '../app/lib/helpGuides.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webAppDir = path.resolve(__dirname, '../app');

const readAppFile = (rel) => fs.readFileSync(path.join(webAppDir, rel), 'utf8');

test('SCENARIOS contains 48 comprehensive safe internal fixture scenarios including zero-day primitives', () => {
  assert.equal(SCENARIOS.length, 48);
  const ids = SCENARIOS.map((s) => s.id);
  for (const requiredId of [
    'mirai-telnet',
    'gatt-bypass',
    'mqtt-inject',
    'ota-downgrade',
    'dns-exfil',
    'elf-stack-canary',
    'ipc-handle-uaf',
    'jtag-debug-unlock',
    'cgi-path-traversal',
    'weak-prng-token-forge',
    'heap-integer-overflow-rce',
    'format-string-aslr-leak',
    'deserialization-rce-gadget',
    'toctou-flash-verify-race',
    'secureboot-dma-pcie-bypass',
    'bootloader-env-cmd-inject',
    'kernel-ioctl-oob-write',
    'wifi-krack-nonce-reuse',
    'emfi-glitch-secureboot',
    'tz-smc-pointer-escape',
    'ebpf-verifier-oob-lpe',
    'dhcp-option-heap-overflow',
    'xml-xxe-ssrf-cloud-meta',
    'nvram-race-factory-reset',
    'uefi-smm-callout',
    'jtag-swd-coldboot-sram',
    'matter-commissioning-spoof',
    'edge-onnx-tensor-rce',
    'opcua-pubsub-uaf',
    'rpmb-rollback-desync',
    'pcie-thunderspy-oprom',
    'riscv-pmp-csr-escape',
    'tls13-0rtt-replay-iot',
    'canfd-uds-seedkey-bypass',
    'container-runc-proc-escape',
    'ota-bsdiff-int-overflow',
    'zigbee-touchlink-key-leak',
    'zwave-s0-downgrade',
    'lorawan-join-replay',
    'modbus-write-coil-takeover',
    'profinet-dcp-topology-spoof',
    'onvif-rtsp-auth-bypass',
    'iec61850-goose-spoof',
    'ble-mesh-provisioning-oob',
    'tr069-cwmp-auth-bypass',
    'ipp-cups-browsed-rce',
    'hl7-fhir-mllp-injection',
    'coap-blockwise-amplification',
  ]) {
    assert.ok(ids.includes(requiredId), `Missing scenario ${requiredId}`);
  }
  const criticalCount = SCENARIOS.filter((s) => s.severity === 'critical').length;
  assert.ok(criticalCount >= 27, `Expected >= 27 critical scenarios, found ${criticalCount}`);

  // Distinct device targets must not collapse onto identical class-level identifiers.
  assert.equal(new Set(ids).size, SCENARIOS.length, 'Scenario IDs must be unique');
  assert.equal(new Set(SCENARIOS.map((s) => s.cvePrecedent)).size, SCENARIOS.length, 'CVE precedents must be unique');
  assert.equal(new Set(SCENARIOS.map((s) => s.cwe)).size, SCENARIOS.length, 'CWE IDs must be unique');
  const syntheticToolNames = /\b(?:probe-fixture|gatt-sim|mqtt-sim|ota-sim|egress-sim|tlv-sim|ipc-sim|uart-sim|http-sim|prng-sim|upnp-sim|fmt-sim|rpc-sim|toctou-sim|dma-sim|uboot-sim|kfuzz-sim|eapol-sim|fault-sim|smc-sim|bpf-sim|dhcp-sim|xml-sim|nvram-sim|smm-sim|swd-sim|matter-sim|npu-sim|opcua-sim|rpmb-sim|pcie-sim|mpu-sim|tls-sim|uds-sim|oci-sim|bspatch-sim)\b/;
  for (const sc of SCENARIOS) {
    for (const frame of sc.terminalFrames) {
      if (frame.kind === 'cmd') {
        assert.match(frame.text, /^(?:analyst@forge-lab:~\$ )?[A-Za-z0-9][A-Za-z0-9._-]*\s/, `Command frame on ${sc.id} should invoke a real tool: ${frame.text}`);
        assert.ok(!syntheticToolNames.test(frame.text), `Synthetic helper leaked in ${sc.id}: ${frame.text}`);
      }
    }
    for (const step of sc.steps) {
      if (step.kind === 'input') {
        assert.ok(!syntheticToolNames.test(step.input), `Synthetic helper leaked in step of ${sc.id}: ${step.input}`);
      }
    }
  }

  for (const sc of SCENARIOS) {
    assert.match(sc.cwe, /^CWE-\d+$/, `Invalid CWE on ${sc.id}`);
    assert.match(sc.cvePrecedent, /^CVE-\d{4}-\d{4,7}$/, `Invalid CVE precedent on ${sc.id}`);
    assert.ok(sc.cvss > 0 && sc.cvss <= 10, `Invalid CVSS on ${sc.id}`);
    assert.ok(sc.fixtureTarget.startsWith('internal://fixture/'), `Non-internal fixtureTarget on ${sc.id}`);
    assert.ok(Array.isArray(sc.remediationSteps) && sc.remediationSteps.length >= 2, `Missing remediationSteps on ${sc.id}`);
    assert.ok(Array.isArray(sc.terminalFrames) && sc.terminalFrames.length >= 4, `Missing terminalFrames on ${sc.id}`);
    for (const frame of sc.terminalFrames) {
      assert.ok(['sys', 'cmd', 'ok', 'hit'].includes(frame.kind), `Invalid frame kind on ${sc.id}`);
      assert.ok(!/https?:\/\/|8\.8\.8\.8|1\.1\.1\.1/i.test(frame.text), `External URL/IP leaked in ${sc.id}: ${frame.text}`);
    }
    for (const step of sc.steps) {
      const serialized = JSON.stringify(step);
      assert.ok(!/https?:\/\/|8\.8\.8\.8|1\.1\.1\.1/i.test(serialized), `External URL/IP leaked in step of ${sc.id}`);
    }
  }
});

test('simSessionStore is SSR-safe and enforces bounded 20-run ring', () => {
  assert.equal(MAX_SIM_RUNS, 20);
  clearSimRuns();
  assert.deepEqual(getSimRuns(), []);

  let notifications = 0;
  const unsub = subscribeSimRuns(() => {
    notifications += 1;
  });

  for (let i = 1; i <= 25; i++) {
    recordSimRun({
      id: `sim-run-${i}`,
      timestamp: `2026-12-15T10:00:${String(i).padStart(2, '0')}.000Z`,
      mode: i % 2 === 0 ? 'attested-twin' : 'sandboxed-fixture',
      targetLabel: `fixture-${i}`,
      deviceId: null,
      firmwareId: null,
      sessionId: null,
      severity: 'critical',
      verdict: `Verdict ${i}`,
      scenarios: [
        {
          id: SCENARIOS[0].id,
          name: SCENARIOS[0].name,
          severity: SCENARIOS[0].severity,
          arch: SCENARIOS[0].arch,
          cwe: SCENARIOS[0].cwe,
          cvePrecedent: SCENARIOS[0].cvePrecedent,
          cvss: SCENARIOS[0].cvss,
          fixtureTarget: SCENARIOS[0].fixtureTarget,
          verdict: `Simulated fault ${i}`,
          stepsExecuted: ['step 1'],
          remediationSteps: SCENARIOS[0].remediationSteps,
        },
      ],
      cves: [{ cveId: SCENARIOS[0].cvePrecedent, cwe: SCENARIOS[0].cwe, cvss: SCENARIOS[0].cvss }],
      terminalSummary: Array.from({ length: 60 }, (_, idx) => `line-${idx}`),
    });
  }

  const runs = getSimRuns();
  assert.equal(runs.length, 20);
  assert.equal(runs[0].id, 'sim-run-25');
  assert.equal(runs[19].id, 'sim-run-6');
  assert.ok(runs[0].terminalSummary.length <= 40, 'terminalSummary should be bounded');
  assert.equal(notifications, 25);

  unsub();
  clearSimRuns();
  assert.equal(getSimRuns().length, 0);
  assert.equal(notifications, 25, 'unsubscribed listener should not receive clear notification');
});

test('simSessionStore syncs with browser sessionStorage when present', () => {
  const store = new Map();
  const prevWindow = globalThis.window;
  globalThis.window = {
    sessionStorage: {
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => {
        store.set(k, String(v));
      },
      removeItem: (k) => {
        store.delete(k);
      },
    },
  };

  try {
    clearSimRuns();
    recordSimRun({
      id: 'sim-browser-1',
      mode: 'sandboxed-fixture',
      targetLabel: 'internal-fixture',
      deviceId: null,
      firmwareId: null,
      sessionId: null,
      severity: 'high',
      verdict: 'Verified locally',
      scenarios: [],
      cves: [],
      terminalSummary: ['ok'],
    });
    const raw = store.get('sf_sim_sessions_v1');
    assert.ok(raw, 'sessionStorage should hold serialized runs');
    const parsed = JSON.parse(raw);
    assert.equal(parsed.length, 1);
    assert.equal(parsed[0].id, 'sim-browser-1');
    clearSimRuns();
    assert.equal(store.has('sf_sim_sessions_v1'), false);
  } finally {
    if (prevWindow === undefined) delete globalThis.window;
    else globalThis.window = prevWindow;
  }
});

test('AttackRunner supports Sandboxed Fixture Mode, Attested Twin Mode, terminal controls & simSessionStore', () => {
  const src = readAppFile('attacks/AttackRunner.tsx');
  assert.ok(src.includes('MAX_TERM_LINES = 250'));
  assert.ok(src.includes('SAFE INTERNAL FIXTURE · NO EXTERNAL TRAFFIC'));
  assert.ok(src.includes('sandboxed-fixture'));
  assert.ok(src.includes('attested-twin'));
  assert.ok(src.includes('recordSimRun'));
  assert.ok(src.includes('Pause') && src.includes('Resume'));
  assert.ok(src.includes('Clear'));
  assert.ok(src.includes('Select All') && src.includes('Critical Only'));
  assert.ok(src.includes("'1x'") && src.includes("'2x'") && src.includes("'instant'"));
  assert.ok(src.includes('scaleX('), 'Progress meter should use GPU-composited scaleX transform');
  assert.ok(src.includes('/reports'));
});

test('Reports renders local simulation findings & exports even when signed out, plus authenticated enrichment', () => {
  const src = readAppFile('reports/Reports.tsx');
  assert.ok(src.includes('getSimRuns') && src.includes('subscribeSimRuns'));
  assert.ok(src.includes('SIMULATED ATTACK FINDINGS &amp; REMEDIATIONS') || src.includes('SIMULATED ATTACK FINDINGS & REMEDIATIONS'));
  assert.ok(src.includes('/v1/ops/reports/dossier'));
  assert.ok(src.includes('/v1/ops/self-scan/status'));
  assert.ok(src.includes('/v1/ops/load-balancer/status'));
  assert.ok(src.includes('CycloneDX VEX 1.5'));
  assert.ok(src.includes('Enterprise Audit (.md)'));
  assert.ok(src.includes('window.print()'));
  // Ensure signedIn === false does NOT short-circuit away the entire report surface
  assert.ok(!/signedIn === false \? \(\s*<div[^>]*>\s*<p[^>]*>Sign in to export/.test(src));
});

test('CopilotPanel covers all 13 HELP_GUIDES and Automated Vulnerability, Bug & Zero-Day Risk Scan', () => {
  assert.equal(HELP_GUIDES.length, 13);
  const src = readAppFile('CopilotPanel.tsx');
  assert.ok(src.includes("from './lib/helpGuides'"));
  assert.ok(src.includes('HELP_GUIDES'));
  assert.ok(src.includes('startTransition'));
  assert.ok(src.includes('vulnerability-bug-zeroday-scan'));
  assert.ok(src.includes('includeSelfScan'));
  assert.ok(src.includes('discoveredIssues'));
  assert.ok(src.includes("'zero-day-risk'"));
  assert.ok(src.includes('issue.classification ?? issue.category'));
  assert.ok(src.includes('cveChecks'));
  assert.ok(src.includes('c.verificationSource ?? c.source'));
  assert.ok(src.includes('m.helpSections && m.helpSections.length > 0'));
  assert.ok(src.includes('selfScanSummary'));
  assert.ok(src.includes('role="alert"') && src.includes('role="status"'));
});

test('CveVerifyPanel surfaces enriched verification, severity, conceptual steps & source badges', () => {
  const src = readAppFile('components/CveVerifyPanel.tsx');
  for (const field of [
    'verificationStatus',
    'inferredSeverity',
    'inferredCvssScore',
    'conceptualExploitationSteps',
    'remediationSteps',
    'processExplanation',
    'nvd-live',
    'mitre-cve-live',
    'circl-live',
    'offline-fallback',
  ]) {
    assert.ok(src.includes(field), `CveVerifyPanel missing ${field}`);
  }
  assert.ok(src.includes('role="alert"') && src.includes('role="status"'));
});

test('SelfScanAndBalancerPanel & ThreatMonitor surface LB, 24/7 Self-Scanner & bounded SIEM stream', () => {
  const panelSrc = readAppFile('components/SelfScanAndBalancerPanel.tsx');
  for (const token of [
    '/v1/ops/load-balancer/status',
    '/v1/ops/load-balancer/config',
    '/v1/ops/self-scan/status',
    '/v1/ops/self-scan/run',
    '/v1/ops/self-scan/toggle',
    'least-connections',
    'round-robin',
    'weighted-response-time',
    'open-circuit',
    'Pause 24/7 Scanner',
    'Resume 24/7 Scanner',
    'Run Self-Scan Now',
    'role="alert"',
    'role="status"',
    'SessionChip',
  ]) {
    assert.ok(panelSrc.includes(token), `SelfScanAndBalancerPanel missing ${token}`);
  }

  const monitorSrc = readAppFile('dashboard/ThreatMonitor.tsx');
  assert.ok(monitorSrc.includes('MAX_SIEM_EVENTS = 60'));
  assert.ok(monitorSrc.includes('<SelfScanAndBalancerPanel />'));
  assert.ok(monitorSrc.includes('setSignedIn(false)'));
  assert.ok(monitorSrc.includes('signedIn === false'));
  assert.ok(monitorSrc.includes('<SessionChip signedIn={false}'));
});
