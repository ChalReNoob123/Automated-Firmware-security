// AI-Driven Threat Detection, Automated Node Isolation & Security Incident Reporting.
//
// Integrates with:
//   - endpointMonitor.ts (live per-route telemetry & attack probe signals)
//   - loadBalancer.ts (real-time compromised node isolation via setNodeHealth)
//   - blockchainLedger.ts (validator quarantine + immutable blinded audit logs)
//   - @sentinelforge/workers (optional ML ensemble risk scoring on payload strings)
import { randomUUID } from 'node:crypto';
import { predictFirmwareVulnerability } from '@sentinelforge/workers';
import { getLoadBalancerStatus, setNodeHealth } from './loadBalancer.js';
import { appendLedgerEntry, setValidatorIsolation } from './blockchainLedger.js';

export type ThreatSignalInput = {
  source: 'endpoint-monitor' | 'ml-ensemble' | 'auth-guard' | 'manual-simulation';
  route: string;
  method: string;
  statusCode: number;
  latencyMs: number;
  clientHash: string;
  nodeId?: string;
  probeTags: string[];
  payloadSample?: string;
  authFailureBurst?: number;
};

export type ThreatIncidentReport = {
  id: string;
  createdAt: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  riskScore: number; // 0..100
  status: 'open' | 'isolated' | 'resolved';
  title: string;
  summary: string;
  affectedRoute: string;
  affectedNodeId: string | null;
  isolatedTargets: { type: 'lb-node' | 'validator'; id: string }[];
  clientHash: string;
  indicators: string[];
  scoreBreakdown: {
    probeWeight: number;
    authBurstWeight: number;
    statusWeight: number;
    mlRiskWeight: number;
  };
  timeline: { at: string; action: string }[];
  remediationSteps: { priority: 'P0' | 'P1' | 'P2'; action: string; rationale: string }[];
};

const MAX_INCIDENTS = 100;
const AUTO_ISOLATE_THRESHOLD = 78;
const incidents: ThreatIncidentReport[] = [];
const isolatedLbNodes = new Map<string, { nodeId: string; reason: string; incidentId: string; at: string }>();
const incidentListeners = new Set<(inc: ThreatIncidentReport) => void>();

let totalSignalsEvaluated = 0;
let totalAutoIsolations = 0;

export function onThreatIncident(listener: (inc: ThreatIncidentReport) => void): () => void {
  incidentListeners.add(listener);
  return () => {
    incidentListeners.delete(listener);
  };
}

function buildRemediation(probeTags: string[], isolatedNode: string | null, riskScore: number): ThreatIncidentReport['remediationSteps'] {
  const steps: ThreatIncidentReport['remediationSteps'] = [];
  if (isolatedNode) {
    steps.push({
      priority: 'P0',
      action: `Verify isolation of ${isolatedNode} and inspect active memory/process logs before re-admitting to the pool.`,
      rationale: 'Prevents lateral movement and ensures compromised node state is wiped or rolled back.',
    });
  }
  if (probeTags.some((t) => t.includes('sqli') || t.includes('cmd') || t.includes('xss') || t.includes('traversal'))) {
    steps.push({
      priority: 'P0',
      action: 'Audit route parameter validation, enforce strict Zod schemas, and rotate session/API tokens.',
      rationale: 'Injection or traversal probes indicate active exploit enumeration.',
    });
  }
  if (probeTags.includes('auth-burst')) {
    steps.push({
      priority: 'P1',
      action: 'Enforce MFA step-up verification, tighten authLimiter budget, and review failed-login client hashes.',
      rationale: 'Repeated 401/403 spikes suggest credential stuffing or RBAC probing.',
    });
  }
  if (probeTags.some((t) => t.includes('scanner') || t.includes('re-probe'))) {
    steps.push({
      priority: 'P1',
      action: 'Keep the attacker fingerprint routed to the stateless puzzle tarpit and rotate protected module DEKs.',
      rationale: 'Exhausts automated scraping/reverse-engineering tooling without harming legitimate users.',
    });
  }
  steps.push({
    priority: riskScore >= 80 ? 'P1' : 'P2',
    action: 'Export incident report JSON/Markdown and verify Merkle inclusion proof on the immutable audit ledger.',
    rationale: 'Maintains tamper-evident compliance forensics for post-incident review.',
  });
  return steps;
}

export function evaluateThreatSignal(input: ThreatSignalInput): {
  riskScore: number;
  severity: ThreatIncidentReport['severity'];
  autoIsolated: boolean;
  incident: ThreatIncidentReport | null;
} {
  totalSignalsEvaluated += 1;

  const probeWeight = Math.min(48, input.probeTags.length * 22);
  const authBurstWeight = Math.min(30, (input.authFailureBurst ?? 0) * 6);
  const statusWeight = input.statusCode >= 500 ? 18 : input.statusCode === 401 || input.statusCode === 403 ? 8 : 0;

  let mlRiskWeight = 0;
  if (input.payloadSample && input.payloadSample.trim().length > 16) {
    try {
      const ml = predictFirmwareVulnerability({ text: input.payloadSample.slice(0, 4000) });
      mlRiskWeight = Math.round(ml.probability * 30);
    } catch {
      mlRiskWeight = 0;
    }
  }

  const riskScore = Math.min(100, probeWeight + authBurstWeight + statusWeight + mlRiskWeight);
  const severity: ThreatIncidentReport['severity'] =
    riskScore >= 80 ? 'critical' : riskScore >= 60 ? 'high' : riskScore >= 35 ? 'medium' : 'low';

  if (riskScore < 55) {
    return { riskScore, severity, autoIsolated: false, incident: null };
  }

  const now = new Date().toISOString();
  const incId = `INC-${randomUUID().slice(0, 8).toUpperCase()}`;
  const isolatedTargets: ThreatIncidentReport['isolatedTargets'] = [];
  const timeline: ThreatIncidentReport['timeline'] = [
    { at: now, action: `Signal scored ${riskScore}/100 (${severity.toUpperCase()}) on ${input.method} ${input.route}` },
  ];

  let autoIsolated = false;
  let targetLbNode: string | null = null;
  if (riskScore >= AUTO_ISOLATE_THRESHOLD) {
    // Choose explicit nodeId if provided, otherwise pick a healthy non-last node so uptime stays >= 1 node
    const lbStatus = getLoadBalancerStatus('primary');
    const healthyNodes = lbStatus.nodes.filter((n) => n.status !== 'open-circuit');
    const candidate = input.nodeId
      ? lbStatus.nodes.find((n) => n.id === input.nodeId)
      : healthyNodes.length > 1
        ? healthyNodes[healthyNodes.length - 1]
        : null;

    if (candidate) {
      const isolated = setNodeHealth(candidate.id, false);
      if (isolated) {
        autoIsolated = true;
        targetLbNode = candidate.id;
        totalAutoIsolations += 1;
        isolatedLbNodes.set(candidate.id, {
          nodeId: candidate.id,
          reason: `Auto-isolated by AI Defense (${incId}, risk ${riskScore}/100)`,
          incidentId: incId,
          at: now,
        });
        isolatedTargets.push({ type: 'lb-node', id: candidate.id });
        timeline.push({ at: now, action: `Load-balancer node ${candidate.id} automatically isolated (circuit opened)` });
      }
    }

    // Only quarantine a validator if quorum remains healthy (>= 3 active of 5)
    if (input.source === 'manual-simulation' || input.probeTags.includes('consensus-tamper')) {
      const qRes = setValidatorIsolation('val-5', true, `${incId}: risk ${riskScore}/100`, 'ai-defense');
      if (qRes) {
        isolatedTargets.push({ type: 'validator', id: qRes.id });
        timeline.push({ at: now, action: `Consensus validator ${qRes.id} quarantined (zero-downtime quorum maintained)` });
      }
    }
  }

  const incident: ThreatIncidentReport = {
    id: incId,
    createdAt: now,
    severity,
    riskScore,
    status: autoIsolated ? 'isolated' : 'open',
    title: `${severity.toUpperCase()} Threat Detected on ${input.method} ${input.route}`,
    summary: autoIsolated
      ? `AI Threat Defense scored risk ${riskScore}/100 and automatically isolated ${isolatedTargets.map((t) => t.id).join(', ')} while keeping remaining quorum/LB nodes live.`
      : `AI Threat Defense flagged elevated risk (${riskScore}/100) from client fingerprint ${input.clientHash.slice(0, 10)}.`,
    affectedRoute: `${input.method} ${input.route}`,
    affectedNodeId: targetLbNode ?? input.nodeId ?? null,
    isolatedTargets,
    clientHash: input.clientHash,
    indicators: input.probeTags.length > 0 ? input.probeTags : ['elevated-risk-score'],
    scoreBreakdown: { probeWeight, authBurstWeight, statusWeight, mlRiskWeight },
    timeline,
    remediationSteps: buildRemediation(input.probeTags, targetLbNode, riskScore),
  };

  incidents.unshift(incident);
  if (incidents.length > MAX_INCIDENTS) incidents.pop();

  appendLedgerEntry({
    event: autoIsolated ? 'ai.node.auto_isolated' : 'ai.threat.detected',
    actor: 'ai-threat-defense',
    severity: severity === 'critical' ? 'critical' : severity === 'high' ? 'high' : 'medium',
    metadata: {
      incidentId: incident.id,
      route: input.route,
      riskScore,
      isolated: isolatedTargets.map((t) => t.id),
      indicators: incident.indicators,
    },
  });

  for (const fn of incidentListeners) {
    try {
      fn(incident);
    } catch {
      /* never disrupt detection loop */
    }
  }

  return { riskScore, severity, autoIsolated, incident };
}

export function restoreIsolatedNode(nodeId: string, actor = 'admin'): { restored: boolean; nodeId: string } {
  const lb = setNodeHealth(nodeId, true);
  const val = nodeId.startsWith('val-') ? setValidatorIsolation(nodeId, false, undefined, actor) : null;
  if (lb) isolatedLbNodes.delete(nodeId);
  const restored = Boolean(lb || val);
  if (restored) {
    for (const inc of incidents) {
      if (inc.isolatedTargets.some((t) => t.id === nodeId) && inc.status === 'isolated') {
        inc.status = 'resolved';
        inc.timeline.push({ at: new Date().toISOString(), action: `Node ${nodeId} manually verified and restored by ${actor}` });
      }
    }
  }
  return { restored, nodeId };
}

export function getAiDefenseStatus() {
  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const inc of incidents) bySeverity[inc.severity] += 1;
  const avgRisk = incidents.length > 0 ? Math.round((incidents.reduce((s, i) => s + i.riskScore, 0) / incidents.length) * 10) / 10 : 0;
  return {
    autoIsolateThreshold: AUTO_ISOLATE_THRESHOLD,
    totalSignalsEvaluated,
    totalAutoIsolations,
    totalIncidents: incidents.length,
    avgRiskScore: avgRisk,
    bySeverity,
    isolatedNodes: [...isolatedLbNodes.values()],
    incidents: incidents.slice(0, 40),
  };
}

export function renderIncidentMarkdown(inc: ThreatIncidentReport): string {
  const lines = [
    `# Security Incident Report: ${inc.id}`,
    '',
    `- **Severity:** ${inc.severity.toUpperCase()} (${inc.riskScore}/100)`,
    `- **Status:** ${inc.status.toUpperCase()}`,
    `- **Detected At:** ${inc.createdAt}`,
    `- **Affected Route:** \`${inc.affectedRoute}\``,
    `- **Client Fingerprint:** \`${inc.clientHash.slice(0, 16)}\``,
    `- **Isolated Targets:** ${inc.isolatedTargets.length ? inc.isolatedTargets.map((t) => `${t.type}:${t.id}`).join(', ') : 'None'}`,
    '',
    '## Summary',
    inc.summary,
    '',
    '## Indicators',
    ...inc.indicators.map((i) => `- \`${i}\``),
    '',
    '## Risk Score Breakdown',
    `- Probe Signatures: ${inc.scoreBreakdown.probeWeight}`,
    `- Auth Failure Burst: ${inc.scoreBreakdown.authBurstWeight}`,
    `- HTTP Status Anomaly: ${inc.scoreBreakdown.statusWeight}`,
    `- ML Ensemble Score: ${inc.scoreBreakdown.mlRiskWeight}`,
    '',
    '## Actionable Remediation Steps',
    ...inc.remediationSteps.map((s) => `- **[${s.priority}]** ${s.action} _(${s.rationale})_`),
    '',
    '## Timeline',
    ...inc.timeline.map((t) => `- \`${t.at}\` — ${t.action}`),
  ];
  return lines.join('\n');
}
