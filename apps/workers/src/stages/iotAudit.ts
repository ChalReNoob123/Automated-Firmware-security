// Defensive IoT Endpoint & Network Telemetry Auditor.
// Inspects device traffic telemetry records, port/protocol hygiene, TLS posture,
// and runs twin-scoped differential protocol + static checks for authorized,
// attested endpoints to detect anomalies and zero-day-class flaws early.
import { BLE_GATT, MQTT, MODBUS, fuzzProtocol, strictTarget } from './protocol.js';

export type NetworkFlowSample = {
  srcDeviceId: string;
  dstHost: string;
  dstPort: number;
  protocol: 'tcp' | 'udp' | 'mqtt' | 'coap' | 'ble' | 'http' | 'https' | 'telnet' | 'modbus';
  bytesOut: number;
  bytesIn: number;
  encrypted: boolean;
  failedAuthCount?: number;
  timestamp: string;
};

export type TrafficAnomaly = {
  id: string;
  deviceId: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  category: 'cleartext-protocol' | 'egress-spike' | 'auth-bruteforce' | 'unexpected-port' | 'beaconing';
  detail: string;
  remediation: string;
};

const RISKY_CLEARTEXT_PORTS = new Set([21, 23, 80, 502, 1883, 5683]);

export function analyzeNetworkTelemetry(flows: NetworkFlowSample[]): {
  anomalies: TrafficAnomaly[];
  riskScore: number;
  checkedFlows: number;
} {
  const anomalies: TrafficAnomaly[] = [];
  const egressByDevice = new Map<string, number[]>();

  for (const f of flows) {
    const arr = egressByDevice.get(f.srcDeviceId) ?? [];
    arr.push(f.bytesOut);
    egressByDevice.set(f.srcDeviceId, arr);

    if (f.protocol === 'telnet' || f.dstPort === 23) {
      anomalies.push({
        id: `anom-telnet-${f.srcDeviceId}-${f.dstPort}`,
        deviceId: f.srcDeviceId,
        severity: 'critical',
        category: 'cleartext-protocol',
        detail: `Cleartext Telnet traffic observed on port ${f.dstPort} to ${f.dstHost}`,
        remediation: 'Disable telnetd in rootfs and enforce SSH/mTLS management plane.',
      });
    } else if (!f.encrypted && RISKY_CLEARTEXT_PORTS.has(f.dstPort)) {
      anomalies.push({
        id: `anom-clear-${f.srcDeviceId}-${f.dstPort}`,
        deviceId: f.srcDeviceId,
        severity: 'high',
        category: 'cleartext-protocol',
        detail: `Unencrypted ${f.protocol.toUpperCase()} flow on port ${f.dstPort} (${f.bytesOut}B out)`,
        remediation: 'Upgrade transport to TLS 1.3 / DTLS with mutual authentication.',
      });
    }

    if ((f.failedAuthCount ?? 0) >= 5) {
      anomalies.push({
        id: `anom-auth-${f.srcDeviceId}-${f.dstHost}`,
        deviceId: f.srcDeviceId,
        severity: 'high',
        category: 'auth-bruteforce',
        detail: `${f.failedAuthCount} failed authentication attempts toward ${f.dstHost}:${f.dstPort}`,
        remediation: 'Apply exponential backoff, account lockout, and rate-limiting on device auth.',
      });
    }
  }

  for (const [deviceId, sizes] of egressByDevice.entries()) {
    if (sizes.length < 3) continue;
    const mean = sizes.reduce((a, b) => a + b, 0) / sizes.length;
    const variance = sizes.reduce((a, b) => a + (b - mean) ** 2, 0) / sizes.length;
    const std = Math.sqrt(variance);
    const max = Math.max(...sizes);
    if (std > 0 && (max - mean) / std >= 2.2 && max > 64 * 1024) {
      anomalies.push({
        id: `anom-egress-${deviceId}`,
        deviceId,
        severity: 'high',
        category: 'egress-spike',
        detail: `Statistical egress spike (${Math.round(max / 1024)} KB vs mean ${Math.round(mean / 1024)} KB, z=${((max - mean) / std).toFixed(2)})`,
        remediation: 'Inspect device outbound firewall rules and verify firmware integrity against known-good SHA-256.',
      });
    }
  }

  const weights = { critical: 35, high: 20, medium: 10, low: 4 };
  const riskScore = Math.min(100, anomalies.reduce((acc, a) => acc + weights[a.severity], 0));
  return { anomalies, riskScore, checkedFlows: flows.length };
}

export type EndpointPentestCheck = {
  vector: string;
  status: 'pass' | 'fail' | 'warn';
  severity: 'critical' | 'high' | 'medium' | 'info';
  detail: string;
  remediation: string;
};

export type EndpointAuditReport = {
  deviceId: string;
  transport: string;
  auditedAt: string;
  checks: EndpointPentestCheck[];
  protocolFindingsCount: number;
  trafficRiskScore: number;
  overallPosture: 'hardened' | 'needs-remediation' | 'critical-exposure';
};

export function auditDeviceEndpoint(input: {
  deviceId: string;
  transport: 'usb' | 'wifi' | 'ble' | 'zigbee' | 'zwave' | 'uart' | 'jtag';
  flows?: NetworkFlowSample[];
  openPorts?: number[];
  tlsVersion?: string;
  secureBootEnabled?: boolean;
}): EndpointAuditReport {
  const checks: EndpointPentestCheck[] = [];
  const ports = new Set(input.openPorts ?? []);

  // 1. Hardware/physical debug surface check
  if (input.transport === 'jtag' || input.transport === 'uart') {
    checks.push({
      vector: 'physical-debug-interface',
      status: 'warn',
      severity: 'high',
      detail: `Endpoint registered over ${input.transport.toUpperCase()} — ensure production fuses lock debug access.`,
      remediation: 'Blow JTAG/SWD security fuses and strip root UART console in production bootargs.',
    });
  } else {
    checks.push({
      vector: 'physical-debug-interface',
      status: 'pass',
      severity: 'info',
      detail: `Primary transport is ${input.transport.toUpperCase()}`,
      remediation: 'Maintain physical tamper controls.',
    });
  }

  // 2. Network service exposure check
  for (const [port, label] of [[23, 'Telnet (23)'], [21, 'FTP (21)'], [502, 'Unencrypted Modbus (502)'], [1883, 'Unencrypted MQTT (1883)']] as const) {
    if (ports.has(port)) {
      checks.push({
        vector: `exposed-port-${port}`,
        status: 'fail',
        severity: port === 23 ? 'critical' : 'high',
        detail: `${label} exposed on endpoint`,
        remediation: `Disable port ${port} and migrate to authenticated TLS/SSH.`,
      });
    }
  }

  // 3. TLS posture check
  if (input.tlsVersion && /^(tls1\.0|tls1\.1|ssl)/i.test(input.tlsVersion)) {
    checks.push({
      vector: 'legacy-tls-cipher',
      status: 'fail',
      severity: 'high',
      detail: `Deprecated protocol ${input.tlsVersion} advertised`,
      remediation: 'Enforce TLS 1.2+ (prefer TLS 1.3) with AEAD ciphers.',
    });
  } else if (input.tlsVersion) {
    checks.push({
      vector: 'tls-transport-security',
      status: 'pass',
      severity: 'info',
      detail: `Modern TLS configured (${input.tlsVersion})`,
      remediation: 'Rotate device certificates automatically.',
    });
  }

  // 4. Secure Boot / Root of Trust check
  if (input.secureBootEnabled === false) {
    checks.push({
      vector: 'secure-boot-enforcement',
      status: 'fail',
      severity: 'critical',
      detail: 'Secure Boot is disabled on endpoint',
      remediation: 'Enable immutable ROM Root-of-Trust verification and anti-rollback eFuses.',
    });
  } else if (input.secureBootEnabled === true) {
    checks.push({
      vector: 'secure-boot-enforcement',
      status: 'pass',
      severity: 'info',
      detail: 'Secure Boot chain verified active',
      remediation: 'Audit monotonic rollback counter increments per OTA.',
    });
  }

  // 5. Protocol state-machine differential verification
  const machine = input.transport === 'ble' ? BLE_GATT : input.transport === 'wifi' ? MQTT : MODBUS;
  const protoRes = fuzzProtocol(machine, strictTarget(machine), { iterations: 1000 });
  checks.push({
    vector: 'protocol-state-machine-spec',
    status: protoRes.findings.length === 0 ? 'pass' : 'fail',
    severity: protoRes.findings.length === 0 ? 'info' : 'high',
    detail: `Differential protocol probe executed ${protoRes.execs} state traces (${protoRes.pairsHit.length} transitions covered)`,
    remediation: 'Maintain strict pairing/auth transition guards.',
  });

  // 6. Traffic anomaly analysis
  const traffic = analyzeNetworkTelemetry(input.flows ?? []);
  for (const a of traffic.anomalies) {
    checks.push({
      vector: `traffic-${a.category}`,
      status: 'fail',
      severity: a.severity === 'low' ? 'medium' : a.severity,
      detail: a.detail,
      remediation: a.remediation,
    });
  }

  const hasCrit = checks.some((c) => c.status === 'fail' && c.severity === 'critical');
  const hasFail = checks.some((c) => c.status === 'fail' || c.status === 'warn');
  return {
    deviceId: input.deviceId,
    transport: input.transport,
    auditedAt: new Date().toISOString(),
    checks,
    protocolFindingsCount: protoRes.findings.length,
    trafficRiskScore: traffic.riskScore,
    overallPosture: hasCrit ? 'critical-exposure' : hasFail ? 'needs-remediation' : 'hardened',
  };
}
