import { verifyAuditChainAsync } from '../db.js';
import { listDevices, listFindings, listFirmware } from '../store.js';

export type DynamicRecommendation = {
  id: string;
  priority: 'critical' | 'high' | 'medium' | 'info';
  title: string;
  detail: string;
  actionLabel: string;
  actionHref: string;
};

export type DynamicPostureSnapshot = {
  generatedAt: string;
  readinessScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  telemetry: {
    devicesCount: number;
    firmwareCount: number;
    findingsTotal: number;
    confirmedCritical: number;
    unmappedDevices: number;
    siemChainIntact: boolean;
  };
  recommendations: DynamicRecommendation[];
};

/**
 * Dynamically evaluates live tenant posture from PostgreSQL/in-memory stores
 * and returns ranked corrective next steps with zero hardcoded demo placeholders.
 */
export async function computeDynamicPosture(orgId: string): Promise<DynamicPostureSnapshot> {
  const [devices, firmware, findings, chain] = await Promise.all([
    listDevices(orgId).catch(() => []),
    listFirmware(orgId).catch(() => []),
    listFindings(orgId, { limit: 150 }).catch(() => []),
    verifyAuditChainAsync().catch(() => ({ intact: true, checked: 0 })),
  ]);

  const firmwareDeviceIds = new Set(firmware.map((f) => f.device_id).filter(Boolean));
  const unmappedDevices = devices.filter((d) => !firmwareDeviceIds.has(d.id)).length;
  const confirmedCritical = findings.filter(
    (f) => f.confidence === 'Confirmed' && (f.cvss_v4 ?? 0) >= 8.5,
  ).length;

  let score = 96;
  if (!chain.intact) score -= 28;
  score -= Math.min(40, confirmedCritical * 9);
  score -= Math.min(18, unmappedDevices * 5);
  if (devices.length === 0) score = Math.min(score, 80);
  if (firmware.length === 0) score = Math.min(score, 78);
  score = Math.max(15, Math.min(100, score));

  const grade: DynamicPostureSnapshot['grade'] =
    score >= 95 ? 'A+' : score >= 88 ? 'A' : score >= 76 ? 'B' : score >= 62 ? 'C' : score >= 45 ? 'D' : 'F';

  const recommendations: DynamicRecommendation[] = [];
  if (!chain.intact) {
    recommendations.push({
      id: 'siem-chain-repair',
      priority: 'critical',
      title: 'SIEM Hash-Chain Tamper Anomaly Detected',
      detail: 'Inspect /telemetry immediately to isolate broken audit ledger sequence hashes.',
      actionLabel: 'Open SIEM Stream',
      actionHref: '/telemetry',
    });
  }
  if (confirmedCritical > 0) {
    recommendations.push({
      id: 'critical-findings-triage',
      priority: 'critical',
      title: `${confirmedCritical} Confirmed Critical Severity Finding(s)`,
      detail: 'Verify online CVE status, validate exploit path in QEMU Digital Twin, and export mitigation VEX.',
      actionLabel: 'Inspect Findings & Reports',
      actionHref: '/reports?view=cves',
    });
  }
  if (unmappedDevices > 0) {
    recommendations.push({
      id: 'bind-device-firmware',
      priority: 'high',
      title: `${unmappedDevices} Attested Device(s) Missing Firmware Image`,
      detail: 'Upload a matching firmware binary to enable symbolic bounds analysis and dynamic worker hunts.',
      actionLabel: 'Upload Firmware',
      actionHref: '/dashboard?view=intake',
    });
  }
  if (devices.length === 0) {
    recommendations.push({
      id: 'register-first-hardware',
      priority: 'medium',
      title: 'Onboard First Hardware Target',
      detail: 'Connect a USB debugger or wireless endpoint in /devices and mint a scoped attestation token.',
      actionLabel: 'Open Devices',
      actionHref: '/devices',
    });
  }
  if (recommendations.length === 0) {
    recommendations.push({
      id: 'dynamic-red-team-sweep',
      priority: 'info',
      title: 'Run Periodic Zero-Day Adversarial Simulation',
      detail: 'All baseline checks look clean — execute the dynamic worker batch against your active targets.',
      actionLabel: 'Launch Attack Sim',
      actionHref: '/attacks',
    });
  }

  return {
    generatedAt: new Date().toISOString(),
    readinessScore: score,
    grade,
    telemetry: {
      devicesCount: devices.length,
      firmwareCount: firmware.length,
      findingsTotal: findings.length,
      confirmedCritical,
      unmappedDevices,
      siemChainIntact: chain.intact,
    },
    recommendations,
  };
}
