import { randomUUID } from 'node:crypto';
import type { MlVulnerabilityReport } from '@sentinelforge/workers';

export type MlAlertRecord = {
  id: string;
  orgId: string;
  sourceLabel: string;
  firmwareId: string | null;
  riskScore: number;
  riskTier: MlVulnerabilityReport['riskTier'];
  probability: number;
  confidence: number;
  topCategories: string[];
  latencyMs: number;
  createdAt: string;
};

const MAX_ALERTS = 150;
const alertsRing: MlAlertRecord[] = [];
const alertListeners = new Set<(alert: MlAlertRecord) => void>();
let totalInferences = 0;
let cumulativeLatencyMs = 0;

export function recordMlAlert(alert: MlAlertRecord): MlAlertRecord {
  alertsRing.unshift(alert);
  if (alertsRing.length > MAX_ALERTS) alertsRing.length = MAX_ALERTS;
  totalInferences += 1;
  cumulativeLatencyMs += alert.latencyMs;
  for (const fn of alertListeners) {
    try {
      fn(alert);
    } catch {
      /* never let closed listener disrupt prediction */
    }
  }
  return alert;
}

export function emitMlAlertFromReport(input: {
  orgId: string;
  sourceLabel: string;
  firmwareId: string | null;
  report: MlVulnerabilityReport;
}): MlAlertRecord {
  const flaggedCats = input.report.categories.filter((c) => c.flagged).map((c) => c.category);
  const alert: MlAlertRecord = {
    id: `mla_${randomUUID().slice(0, 10)}`,
    orgId: input.orgId,
    sourceLabel: input.sourceLabel,
    firmwareId: input.firmwareId,
    riskScore: input.report.riskScore,
    riskTier: input.report.riskTier,
    probability: input.report.probability,
    confidence: input.report.confidence,
    topCategories:
      flaggedCats.length > 0
        ? flaggedCats.slice(0, 3)
        : [input.report.categories[0]?.category ?? 'general'],
    latencyMs: input.report.latencyMs,
    createdAt: new Date().toISOString(),
  };
  return recordMlAlert(alert);
}

export function getOrgMlAlerts(orgId: string, limit = 50): MlAlertRecord[] {
  const bounded = Math.min(100, Math.max(1, limit || 50));
  return alertsRing.filter((a) => a.orgId === orgId).slice(0, bounded);
}

export function getMlRuntimeStats() {
  return {
    totalInferences,
    avgLatencyMs:
      totalInferences > 0 ? Math.round((cumulativeLatencyMs / totalInferences) * 100) / 100 : 0,
    bufferedAlerts: alertsRing.length,
    executionMode: 'pure-typescript-in-process' as const,
  };
}

export function onOrgMlAlert(orgId: string, fn: (alert: MlAlertRecord) => void): () => void {
  const wrapper = (alert: MlAlertRecord) => {
    if (alert.orgId === orgId) fn(alert);
  };
  alertListeners.add(wrapper);
  return () => {
    alertListeners.delete(wrapper);
  };
}
