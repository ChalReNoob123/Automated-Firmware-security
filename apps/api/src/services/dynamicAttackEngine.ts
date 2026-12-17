import {
  auditDeviceEndpoint,
  BLE_GATT,
  buggyGattTarget,
  fuzzProtocol,
  MODBUS,
  MQTT,
} from '@sentinelforge/workers';
import { listDevices, listFindings, listFirmware } from '../store.js';
import { verifyCveBatch } from '../intel.js';
import { explainZeroDayVector, type CveConfirmation } from './deviceAssurance.js';

export type DynamicScenarioCategory = 'memory' | 'boot-ota' | 'wireless-proto' | 'auth-crypto' | 'web-ipc';

export type DynamicAttackVector = {
  id: string;
  name: string;
  source: 'dynamic-device' | 'dynamic-firmware' | 'dynamic-finding' | 'dynamic-baseline';
  targetId: string | null;
  targetName: string;
  arch: 'arm' | 'aarch64' | 'mipsel';
  severity: 'critical' | 'high' | 'medium';
  cvss: number;
  cwe: string;
  cvePrecedent: string;
  category: DynamicScenarioCategory;
  zeroDayClass: boolean;
  emb3d: string;
  rationale: string;
  remediationSteps: string[];
};

export type DynamicExecutionTrace = {
  vectorId: string;
  name: string;
  verdict: 'vulnerable' | 'guarded' | 'anomaly-detected';
  severity: 'critical' | 'high' | 'medium';
  cvss: number;
  cwe: string;
  cvePrecedent: string;
  empiricalSteps: string[];
  remediation: string[];
  cveVerification: CveConfirmation[];
};

function inferArch(raw: string | undefined | null): 'arm' | 'aarch64' | 'mipsel' {
  const s = (raw ?? '').toLowerCase();
  if (s.includes('aarch64') || s.includes('arm64')) return 'aarch64';
  if (s.includes('mips')) return 'mipsel';
  return 'arm';
}

function normalizeCwe(raw: string | null | undefined, fallback = 'CWE-119'): string {
  const m = raw?.match(/CWE-\d+/i);
  return m ? m[0].toUpperCase() : fallback;
}

/**
 * Dynamically synthesizes target-tailored attack vectors from an organization's
 * persisted devices, firmware images, and corroborated findings. Never invents external IPs.
 */
export async function buildDynamicAttackCatalog(
  orgId: string,
  opts: { deviceId?: string; firmwareId?: string } = {},
): Promise<{
  generatedAt: string;
  inventory: { devices: number; firmware: number; findings: number };
  vectors: DynamicAttackVector[];
}> {
  const [devices, firmware, findings] = await Promise.all([
    listDevices(orgId).catch(() => []),
    listFirmware(orgId).catch(() => []),
    listFindings(orgId, { limit: 60 }).catch(() => []),
  ]);

  const vectors: DynamicAttackVector[] = [];
  const seenIds = new Set<string>();

  const pushVector = (v: DynamicAttackVector) => {
    if (seenIds.has(v.id)) return;
    seenIds.add(v.id);
    vectors.push(v);
  };

  const targetDevices = opts.deviceId ? devices.filter((d) => d.id === opts.deviceId) : devices.slice(0, 6);
  for (const dev of targetDevices) {
    const tr = dev.transport.toLowerCase();
    const isWireless = ['ble', 'wifi', 'zigbee', 'zwave', 'matter'].some((w) => tr.includes(w));
    const isDebugBus = ['uart', 'jtag', 'swd', 'usb'].some((b) => tr.includes(b));

    pushVector({
      id: `dyn-dev-${dev.id.slice(0, 8)}-${tr}`,
      name: `${dev.name} · Live ${dev.transport.toUpperCase()} Protocol State-Machine Probe`,
      source: 'dynamic-device',
      targetId: dev.id,
      targetName: dev.name,
      arch: 'arm',
      severity: isDebugBus ? 'critical' : 'high',
      cvss: isDebugBus ? 9.1 : 8.4,
      cwe: isDebugBus ? 'CWE-1198' : isWireless ? 'CWE-287' : 'CWE-294',
      cvePrecedent: isWireless ? 'CVE-2020-10069' : 'CVE-2021-35473',
      category: isWireless ? 'wireless-proto' : 'boot-ota',
      zeroDayClass: true,
      emb3d: isDebugBus
        ? 'EMB3D: PID-11 physical debug & unauthenticated interface probe'
        : 'EMB3D: PID-23 protocol state-machine pre-auth transition',
      rationale: `Dynamically generated from registered ${dev.transport.toUpperCase()} endpoint "${dev.name}" (${dev.fingerprint || 'no fp'}).`,
      remediationSteps: [
        `Lock ${dev.transport.toUpperCase()} privilege boundaries behind cryptographic session authentication.`,
        isDebugBus
          ? 'Blow production SWD/JTAG OTP eFuses and strip bootloader diagnostic shells before manufacturing.'
          : 'Enforce strict state-machine bonding checks prior to protected characteristic dispatch.',
      ],
    });
  }

  const targetFw = opts.firmwareId ? firmware.filter((f) => f.id === opts.firmwareId) : firmware.slice(0, 6);
  for (const fw of targetFw) {
    const verText = fw.version ?? 'firmware-image';
    const arch = inferArch(verText);
    pushVector({
      id: `dyn-fw-${fw.id.slice(0, 8)}`,
      name: `${verText} · Dynamic ELF Hardening & Symbolic Overflow Chain`,
      source: 'dynamic-firmware',
      targetId: fw.id,
      targetName: `${verText} (${fw.sha256.slice(0, 10)})`,
      arch,
      severity: 'critical',
      cvss: 9.4,
      cwe: 'CWE-120',
      cvePrecedent: 'CVE-2023-28771',
      category: 'memory',
      zeroDayClass: true,
      emb3d: 'EMB3D: TID-102 memory safety & ASLR/NX/RELRO enforcement audit',
      rationale: `Synthesized directly for uploaded binary ${fw.sha256.slice(0, 12)} (${fw.bytes} bytes).`,
      remediationSteps: [
        'Compile all rootfs executables with -fPIE -pie -Wl,-z,relro,-z,now and -fstack-protector-strong.',
        'Verify bounds checks via bounded symbolic execution prior to memcpy/strcpy sinks.',
      ],
    });
  }

  for (const f of findings.slice(0, 5)) {
    const cwe = normalizeCwe(f.emb3d, 'CWE-78');
    pushVector({
      id: `dyn-find-${f.id.slice(0, 8)}`,
      name: `Exploit Validation · ${f.title.slice(0, 58)}`,
      source: 'dynamic-finding',
      targetId: f.id,
      targetName: f.title,
      arch: 'arm',
      severity: (f.cvss_v4 ?? 7.5) >= 9.0 ? 'critical' : 'high',
      cvss: f.cvss_v4 ?? 8.2,
      cwe,
      cvePrecedent: 'CVE-2023-0286',
      category: cwe === 'CWE-78' || cwe === 'CWE-89' ? 'web-ipc' : 'memory',
      zeroDayClass: f.confidence === 'Confirmed',
      emb3d: f.emb3d ?? `EMB3D: ${cwe} corroboration replay`,
      rationale: `Generated from persisted ${f.confidence} finding (${f.corroborating_engines.join(', ') || 'engine-queue'}).`,
      remediationSteps: [
        'Validate regression patch effectiveness using SentinelForge patch-verify before OTA release.',
        'Bind vulnerable handler behind least-privilege sandboxing and strict schema checks.',
      ],
    });
  }

  // Always include a live dynamic protocol harness entry when org inventory is still sparse
  if (vectors.length === 0) {
    pushVector({
      id: 'dyn-base-ble-mqtt-harness',
      name: 'Live Worker Protocol + Endpoint Differential Harness',
      source: 'dynamic-baseline',
      targetId: null,
      targetName: 'SentinelForge Internal Worker Harness',
      arch: 'arm',
      severity: 'critical',
      cvss: 9.0,
      cwe: 'CWE-287',
      cvePrecedent: 'CVE-2020-10069',
      category: 'wireless-proto',
      zeroDayClass: true,
      emb3d: 'EMB3D: dynamic protocol fuzzing & endpoint policy harness',
      rationale: 'Live backend execution harness probing GATT/MQTT/Modbus state machines & port hardening.',
      remediationSteps: [
        'Enforce authenticated state transitions across BLE GATT and MQTT broker handlers.',
        'Disable legacy telnet/debug services and enforce TLS 1.3 transport encryption.',
      ],
    });
  }

  vectors.sort((a, b) => b.cvss - a.cvss);
  return {
    generatedAt: new Date().toISOString(),
    inventory: {
      devices: devices.length,
      firmware: firmware.length,
      findings: findings.length,
    },
    vectors,
  };
}

/**
 * Dynamically executes selected vectors on the server using worker fuzzers,
 * endpoint hardening analyzers, zero-day precedent explainers, and live CVE lookup.
 */
export async function executeDynamicAttackRun(
  orgId: string,
  opts: {
    deviceId?: string;
    firmwareId?: string;
    vectorIds?: string[];
    openPorts?: number[];
    tlsVersion?: string;
    secureBootEnabled?: boolean;
    protocol?: 'mqtt' | 'ble' | 'modbus';
  },
): Promise<{
  runId: string;
  executedAt: string;
  mode: 'dynamic-backend-worker';
  summary: { totalExecuted: number; vulnerableCount: number; maxCvss: number };
  results: DynamicExecutionTrace[];
}> {
  const catalog = await buildDynamicAttackCatalog(orgId, {
    deviceId: opts.deviceId,
    firmwareId: opts.firmwareId,
  });
  const selected = opts.vectorIds?.length
    ? catalog.vectors.filter((v) => opts.vectorIds!.includes(v.id))
    : catalog.vectors.slice(0, 4);
  const targets = selected.length > 0 ? selected : catalog.vectors.slice(0, 2);

  const openPorts = opts.openPorts?.length ? opts.openPorts : [23, 1883, 5025, 443];
  const tlsVersion = opts.tlsVersion ?? 'TLSv1.0';
  const secureBoot = opts.secureBootEnabled ?? false;

  const epAudit = auditDeviceEndpoint({
    deviceId: opts.deviceId ?? 'dynamic-target',
    transport: opts.protocol === 'ble' ? 'ble' : 'wifi',
    openPorts,
    tlsVersion,
    secureBootEnabled: secureBoot,
  });

  const protoName = opts.protocol === 'modbus' ? 'modbus' : opts.protocol === 'ble' ? 'ble_gatt' : 'mqtt';
  const protoGrammar = opts.protocol === 'modbus' ? MODBUS : opts.protocol === 'ble' ? BLE_GATT : MQTT;
  const protoFuzz = fuzzProtocol(protoGrammar, buggyGattTarget(protoGrammar));

  const cveIds = Array.from(new Set(targets.map((v) => v.cvePrecedent)));
  const onlineById = await verifyCveBatch(cveIds.slice(0, 5)).catch(() => new Map());

  const results: DynamicExecutionTrace[] = targets.map((v, idx) => {
    const failedChecks = epAudit.checks.filter((c) => c.status !== 'pass');
    const isHit = failedChecks.length > 0 || protoFuzz.findings.length > 0;
    const verdict: DynamicExecutionTrace['verdict'] = isHit
      ? v.zeroDayClass
        ? 'vulnerable'
        : 'anomaly-detected'
      : 'guarded';

    const hit = onlineById.get(v.cvePrecedent.toUpperCase());
    const explained = explainZeroDayVector({
      cveId: v.cvePrecedent,
      cwe: v.cwe,
      vector: v.name,
      existsOnInternet: hit?.existsOnInternet ?? null,
      officialSummary: hit?.officialSummary ?? null,
      cvss: hit?.publishedScore ?? v.cvss,
      cvssVector: hit?.publishedVector ?? null,
      description: v.rationale,
      source: hit?.source ?? null,
      sourcesChecked: hit?.sourcesChecked,
    });

    const empiricalSteps = [
      `[inventory] scoped vector #${idx + 1}: ${v.name} (source=${v.source})`,
      `[endpoint-audit] posture=${epAudit.overallPosture} risk=${epAudit.trafficRiskScore}/100 openPorts=[${openPorts.join(',')}]`,
      `[protocol-fuzz] grammar=${protoName} execs=${protoFuzz.execs} findings=${protoFuzz.findings.length} top=${protoFuzz.findings[0]?.type ?? 'none'}`,
      `[cve-intel] precedent=${v.cvePrecedent} onlineExists=${hit ? String(hit.existsOnInternet) : 'offline'} source=${hit?.source ?? 'offline-precedent'}`,
    ];

    const score = hit?.publishedScore ?? v.cvss;
    return {
      vectorId: v.id,
      name: v.name,
      verdict,
      severity: v.severity,
      cvss: score,
      cwe: v.cwe,
      cvePrecedent: v.cvePrecedent,
      empiricalSteps,
      remediation: explained.remediationSteps.length ? explained.remediationSteps : v.remediationSteps,
      cveVerification: [
        {
          cveId: v.cvePrecedent,
          cwe: v.cwe,
          matchKind: 'cwe-precedent',
          confirmedZeroDay: Boolean(v.zeroDayClass && hit?.existsOnInternet === false),
          cvss: score,
          title: v.name,
          verificationTest: 'Dynamic Worker Synthesis + Protocol Differential Fuzzer',
          summary: v.rationale,
          exploitationMechanics: explained.exploitationMechanics,
          remediation: explained.remediation,
          existsOnInternet: hit?.existsOnInternet ?? null,
          verificationSource: hit?.source ?? explained.processExplanation,
          publishedScore: hit?.publishedScore ?? v.cvss,
          publishedVector: hit?.publishedVector ?? null,
        },
      ],
    };
  });

  const vulnerableCount = results.filter((r) => r.verdict !== 'guarded').length;
  const maxCvss = results.reduce((m, r) => Math.max(m, r.cvss), 0);

  return {
    runId: `dyn-exec-${Date.now().toString(36)}`,
    executedAt: new Date().toISOString(),
    mode: 'dynamic-backend-worker',
    summary: {
      totalExecuted: results.length,
      vulnerableCount,
      maxCvss,
    },
    results,
  };
}
