'use client';
import { memo, useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Code, Empty } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import CveVerifyPanel from '../components/CveVerifyPanel';
import ManualCommandPanel from '../components/ManualCommandPanel';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import type { WorkspaceSubPage } from '../components/MultiPageWorkspace';
import type { LbStatusResponse, SelfScanReport, SelfScanStatusResponse } from '../components/SelfScanAndBalancerPanel';
import { apiFetch, getAccess } from '../lib/auth';
import { priority } from '../lib/scoring';
import { clearSimRuns, getSimRuns, subscribeSimRuns, type SimSessionRun } from '../lib/simSessionStore';
import { fmtUtcDateTime } from '../lib/time';
import { useHydrated } from '../lib/useHydrated';
import CloudArchivePanel from './CloudArchivePanel';

type CveBadgeRef = {
  cveId: string;
  cwe: string;
  matchKind: 'sbom-direct' | 'cwe-precedent';
  confirmedZeroDay: boolean;
};

type Finding = {
  id: string;
  title: string;
  emb3d: string | null;
  cvss_v4: number | null;
  epss: number | null;
  ssvc: string | null;
  confidence: string;
  corroborating_engines: string[];
  why_flagged: string | null;
  snapshot_ref: string | null;
  created_at: string;
  priority?: number | null;
  cves?: CveBadgeRef[];
};

type CveConfirmationRow = {
  cveId: string;
  cwe: string;
  matchKind: 'sbom-direct' | 'cwe-precedent';
  confirmedZeroDay: boolean;
  zeroDayClassCandidate?: boolean;
  cvss: number;
  cvssBasis?: 'published-nvd' | 'class-estimate' | 'none';
  cvssVersion?: '3.1' | '2.0';
  title: string;
  verificationTest: string;
  summary: string;
  exploitationMechanics?: string;
  remediation?: string;
  conceptualExploitationSteps?: string[];
  remediationSteps?: string[];
  existsOnInternet?: boolean | null;
  verificationSource?: string;
  publishedScore?: number | null;
  publishedVector?: string | null;
  linkedFindingIds: string[];
  linkedTestIds: string[];
};

type DeviceTestRecord = {
  id: string;
  deviceId: string;
  firmwareId: string | null;
  sessionId: string | null;
  kind: 'zero-day-hunt' | 'emulator-fuzz' | 'attack-sim' | 'endpoint-audit' | 'device-lab';
  name: string;
  verdict: string;
  severity: 'critical' | 'high' | 'medium' | 'info';
  cvss: number;
  steps: string[];
  cvesConfirmed: { cveId: string; cwe: string; matchKind: string; confirmedZeroDay: boolean }[];
  createdAt: string;
};

type DossierDevice = { id: string; name: string; transport: string; fingerprint?: string | null };

type DossierResponse = {
  generatedAt: string;
  devices: DossierDevice[];
  selectedDevice: DossierDevice | null;
  summary: {
    totalFindings: number;
    confirmedFindings?: number;
    confirmedZeroDays: number;
    zeroDayClassCandidates?: number;
    totalConfirmedCves: number;
    sbomDirectCves: number;
    precedentZeroDayCves: number;
    testsAndAttacksExecuted: number;
    attacksExecuted: number;
    siemChainIntact: boolean;
    siemChecked: number;
    watchdogIncidents: number;
  };
  confirmedCves: CveConfirmationRow[];
  testsAndAttacks: DeviceTestRecord[];
  findings: Finding[];
  platformSecurity?: {
    selfScan: SelfScanReport | null;
    loadBalancer: LbStatusResponse | null;
  };
};

const KIND_LABEL: Record<DeviceTestRecord['kind'], string> = {
  'zero-day-hunt': 'Zero-Day Hunter',
  'emulator-fuzz': 'Emulator Boundary Fuzzer',
  'attack-sim': 'Attack Simulator',
  'endpoint-audit': 'Endpoint Audit',
  'device-lab': 'Device Lab Probe',
};

function download(name: string, text: string, type: string) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}

function escPrintHtml(v: unknown): string {
  return String(v ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function toPrintHtmlDossier(opts: {
  findings: Finding[];
  cves: CveConfirmationRow[];
  tests: DeviceTestRecord[];
  simRuns: SimSessionRun[];
  selectedDevice: DossierDevice | null;
  selfScan: SelfScanReport | null;
  loadBalancer: LbStatusResponse | null;
  dossier: DossierResponse | null;
}): string {
  const { findings, cves, tests, simRuns, selectedDevice, selfScan, loadBalancer, dossier } = opts;
  const targetTitle = selectedDevice
    ? `${selectedDevice.name} (${selectedDevice.transport.toUpperCase()})`
    : 'All Fleet Devices';
  const simScenarios = simRuns.flatMap((r) => r.scenarios.map((sc) => ({ run: r, sc })));
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>SentinelForge Assurance Dossier — ${escPrintHtml(targetTitle)}</title>
<style>
  @page { size: A4; margin: 16mm 14mm 18mm 14mm; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: 'Inter', 'Segoe UI', system-ui, -apple-system, sans-serif; color: #0f172a; background: #ffffff; line-height: 1.5; font-size: 11pt; }
  .doc { max-width: 960px; margin: 0 auto; padding: 28px 32px; }
  .masthead { display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; border-bottom: 2px solid #0f172a; padding-bottom: 14px; margin-bottom: 18px; }
  .eyebrow { font-size: 9pt; letter-spacing: 1.8px; text-transform: uppercase; font-weight: 700; color: #0369a1; }
  h1 { margin: 4px 0 4px; font-size: 20pt; font-weight: 800; letter-spacing: -0.02em; color: #0f172a; }
  .meta { font-size: 9.5pt; color: #475569; }
  .seal { text-align: right; font-size: 9pt; color: #334155; }
  .classif { display: inline-block; padding: 3px 8px; border: 1px solid #0f172a; font-weight: 700; font-size: 8.5pt; letter-spacing: 1px; margin-bottom: 6px; }
  .kpis { display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 20px; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 9px 10px; background: #f8fafc; }
  .kpi span { display: block; font-size: 7.5pt; text-transform: uppercase; letter-spacing: 0.8px; color: #475569; font-weight: 700; }
  .kpi strong { display: block; font-size: 15pt; font-weight: 800; color: #0f172a; margin-top: 2px; }
  h2 { font-size: 12pt; text-transform: uppercase; letter-spacing: 1px; color: #0f172a; border-bottom: 1px solid #cbd5e1; padding-bottom: 5px; margin: 20px 0 10px; }
  table { width: 100%; border-collapse: collapse; font-size: 9.5pt; margin-bottom: 14px; }
  th { background: #f1f5f9; color: #334155; text-align: left; padding: 7px 8px; border-bottom: 1.5px solid #94a3b8; font-size: 8.5pt; text-transform: uppercase; letter-spacing: 0.5px; }
  td { padding: 7px 8px; border-bottom: 1px solid #e2e8f0; vertical-align: top; }
  .pill { display: inline-block; padding: 1px 6px; border-radius: 4px; font-size: 8pt; font-weight: 700; border: 1px solid #cbd5e1; }
  .crit { color: #991b1b; background: #fef2f2; border-color: #fecaca; }
  .high { color: #92400e; background: #fffbeb; border-color: #fde68a; }
  .ok { color: #065f46; background: #ecfdf5; border-color: #a7f3d0; }
  .card { border: 1px solid #cbd5e1; border-radius: 6px; padding: 10px 12px; margin-bottom: 10px; break-inside: avoid; page-break-inside: avoid; }
  .foot { margin-top: 24px; padding-top: 10px; border-top: 1px solid #cbd5e1; display: flex; justify-content: space-between; font-size: 8.5pt; color: #64748b; }
  .print-btn { padding: 7px 14px; border: 1px solid #0f172a; background: #0f172a; color: #ffffff; border-radius: 6px; cursor: pointer; font-weight: 600; font-size: 10pt; margin-bottom: 14px; }
  @media print { .no-print { display: none !important; } .doc { padding: 0; max-width: 100%; } }
</style>
</head>
<body>
<div class="doc">
  <button class="print-btn no-print" onclick="window.print()">Print / Save as PDF</button>
  <header class="masthead">
    <div>
      <div class="eyebrow">SentinelForge v3 · Security Assurance Dossier</div>
      <h1>Firmware &amp; Hardware Security Assessment</h1>
      <div class="meta">Scope: <strong>${escPrintHtml(targetTitle)}</strong> · Generated: ${escPrintHtml(fmtUtcDateTime(Date.now()))}</div>
    </div>
    <div class="seal">
      <div class="classif">AUTHORIZED AUDIT</div>
      <div>SIEM Chain: <strong>${dossier?.summary.siemChainIntact ? 'INTACT' : 'STANDBY'}</strong></div>
      <div>Self-Scan: <strong>${selfScan ? `${selfScan.score}/100 (${selfScan.status.toUpperCase()})` : 'N/A'}</strong></div>
    </div>
  </header>

  <section class="kpis">
    <div class="kpi"><span>Simulations</span><strong>${simScenarios.length + tests.length}</strong></div>
    <div class="kpi"><span>Confirmed findings</span><strong>${dossier?.summary.confirmedFindings ?? 0}</strong></div>
    <div class="kpi"><span>CVE correlations</span><strong>${cves.length}</strong></div>
    <div class="kpi"><span>Findings</span><strong>${findings.length}</strong></div>
    <div class="kpi"><span>LB Healthy</span><strong>${loadBalancer ? `${loadBalancer.nodes.filter((n) => n.status === 'healthy').length}/${loadBalancer.nodes.length}` : 'N/A'}</strong></div>
  </section>

  ${simScenarios.length > 0 ? `<h2>Attack Simulation Findings &amp; Remediations (${simScenarios.length})</h2>
  <table><thead><tr><th>Scenario</th><th>Severity</th><th>CWE / CVE</th><th>CVSS</th><th>Verdict &amp; Remediations</th></tr></thead><tbody>
  ${simScenarios.map(({ sc }) => `<tr><td><strong>${escPrintHtml(sc.name)}</strong><br/><span style="color:#475569;font-size:8.5pt">${escPrintHtml(sc.fixtureTarget)}</span></td><td><span class="pill ${sc.severity === 'critical' ? 'crit' : 'high'}">${escPrintHtml(sc.severity.toUpperCase())}</span></td><td>${escPrintHtml(sc.cwe)}<br/>${escPrintHtml(sc.cvePrecedent)}</td><td>${escPrintHtml(sc.cvss)}</td><td>${escPrintHtml(sc.verdict)}<br/><em>Fix:</em> ${escPrintHtml(sc.remediationSteps.join(' · '))}</td></tr>`).join('')}
  </tbody></table>` : ''}

  ${cves.length > 0 ? `<h2>CVE Correlations &amp; Zero-Day Precedents (${cves.length})</h2>
  ${cves.map((c) => `<div class="card"><div><span class="pill ${c.matchKind === 'sbom-direct' ? 'crit' : 'high'}">${escPrintHtml(c.cveId)}</span> <span class="pill">${escPrintHtml(c.cwe)}</span> <span class="pill">${c.cvssBasis === 'class-estimate' ? 'CVSS (class est.) ' : 'CVSS '}${escPrintHtml(c.publishedScore ?? c.cvss)}</span></div><div style="margin-top:4px"><strong>${escPrintHtml(c.title)}</strong></div><div style="font-size:9.5pt;color:#334155;margin-top:3px">${escPrintHtml(c.summary)}</div>${c.remediation ? `<div style="font-size:9pt;color:#065f46;margin-top:4px"><strong>Remediation:</strong> ${escPrintHtml(c.remediation)}</div>` : ''}</div>`).join('')}` : ''}

  ${findings.length > 0 ? `<h2>Evidence-Backed Findings Queue (${findings.length})</h2>
  <table><thead><tr><th>Finding</th><th>Confidence</th><th>Engines</th><th>Summary</th></tr></thead><tbody>
  ${findings.map((f) => `<tr><td><strong>${escPrintHtml(f.title)}</strong></td><td><span class="pill ${f.confidence === 'Confirmed' ? 'ok' : 'high'}">${escPrintHtml(f.confidence)}</span></td><td>${escPrintHtml((f.corroborating_engines ?? []).join(', '))}</td><td>${escPrintHtml(f.why_flagged ?? 'Corroborated finding')}</td></tr>`).join('')}
  </tbody></table>` : ''}

  <footer class="foot">
    <span>SentinelForge Hardware &amp; Firmware Assurance Platform</span>
    <span>Attestation-gated · Tamper-evident SIEM audit trail</span>
  </footer>
</div>
</body>
</html>`;
}

function escapeMdCell(value: string | null | undefined): string {
  return String(value ?? '—')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

function toMarkdown(opts: {
  findings: Finding[];
  cves: CveConfirmationRow[];
  tests: DeviceTestRecord[];
  simRuns: SimSessionRun[];
  selectedDevice: DossierDevice | null;
  selfScan: SelfScanReport | null;
  loadBalancer: LbStatusResponse | null;
}): string {
  const { findings, cves, tests, simRuns, selectedDevice, selfScan, loadBalancer } = opts;
  const header = selectedDevice
    ? `# SentinelForge Device Assurance Report — ${selectedDevice.name} (${selectedDevice.transport.toUpperCase()})`
    : '# SentinelForge Security Findings, Attack Simulation & Assurance Report';
  const lines = [
    header,
    `_Generated ${fmtUtcDateTime(Date.now())} — ${findings.length} finding(s), ${cves.length} confirmed CVE reference(s), ${simRuns.length} terminal simulation batch(es), ${tests.length} backend test/attack run(s)_`,
    '',
  ];

  if (simRuns.length > 0) {
    lines.push(
      '## Simulated Attack Findings & Remediations',
      '| Time | Mode | Scenario | Severity | CWE / CVE | CVSS | Verdict |',
      '|---|---|---|---|---|---|---|',
    );
    for (const run of simRuns) {
      for (const sc of run.scenarios) {
        lines.push(
          `| ${escapeMdCell(fmtUtcDateTime(run.timestamp))} | ${escapeMdCell(run.mode)} | ${escapeMdCell(sc.name)} | ${sc.severity.toUpperCase()} | ${escapeMdCell(`${sc.cwe} / ${sc.cvePrecedent}`)} | ${sc.cvss} | ${escapeMdCell(sc.verdict)} |`,
        );
        if (sc.remediationSteps.length > 0) {
          lines.push(`> **Remediations (${sc.cwe}):** ${sc.remediationSteps.map((r) => r.replace(/\r?\n/g, ' ')).join(' · ')}`);
        }
      }
    }
    lines.push('');
  }

  if (cves.length > 0) {
    lines.push('## CVE Correlations & Zero-Day Precedent Benchmarks', '| CVE | CWE | Internet Check | Classification | CVSS | Verified By | Finding / Class |', '|---|---|---|---|---|---|---|');
    for (const c of cves) {
      const kind = c.matchKind === 'sbom-direct' ? 'Published CVE (SBOM Match)' : 'CWE Class Precedent (Estimate)';
      const inet = c.existsOnInternet === true ? `Verified (${c.verificationSource ?? 'live'})` : c.existsOnInternet === false ? 'Not in NVD (Novel Candidate)' : 'Cached/Offline';
      const cvssCell = `${c.publishedScore ?? c.cvss}${c.cvssBasis === 'class-estimate' ? ' (severity-class estimate)' : ''}`;
      lines.push(
        `| ${escapeMdCell(c.cveId)} | ${escapeMdCell(c.cwe)} | ${inet} | ${kind} | ${cvssCell} | ${escapeMdCell(c.verificationTest)} | ${escapeMdCell(c.title)} |`,
      );
      if (c.exploitationMechanics) lines.push(`> **Exploitation Mechanics:** ${c.exploitationMechanics.replace(/\r?\n/g, ' ')}`);
      if (c.remediation) lines.push(`> **Remediation:** ${c.remediation.replace(/\r?\n/g, ' ')}`);
    }
    lines.push('');
  }

  if (tests.length > 0) {
    lines.push('## Executed Backend Tests & Attested Attacks', '| Time | Module | Test / Scenario | Severity | Verdict | Correlated CVEs |', '|---|---|---|---|---|---|');
    for (const t of tests) {
      const cvList = t.cvesConfirmed.map((x) => x.cveId).join(', ') || '—';
      lines.push(
        `| ${escapeMdCell(fmtUtcDateTime(t.createdAt))} | ${escapeMdCell(KIND_LABEL[t.kind])} | ${escapeMdCell(t.name)} | ${t.severity.toUpperCase()} | ${escapeMdCell(t.verdict)} | ${escapeMdCell(cvList)} |`,
      );
    }
    lines.push('');
  }

  if (selfScan || loadBalancer) {
    lines.push('## Platform Self-Audit & Load Balancer Summary');
    if (selfScan) {
      lines.push(`- **24/7 Self-Scanner Score:** ${selfScan.score}/100 (${selfScan.status.toUpperCase()}) — ${selfScan.checksPassed}/${selfScan.checksRun} checks passed`);
      lines.push(`- **Self-Audit Process:** ${selfScan.processSummary}`);
      for (const f of selfScan.findings.slice(0, 8)) {
        lines.push(`  - [${f.severity.toUpperCase()} / ${f.status.toUpperCase()}] ${f.title}: ${f.evidence} → *Remediation:* ${f.remediation}`);
      }
    }
    if (loadBalancer) {
      const healthyCount = loadBalancer.nodes.filter((n) => n.status === 'healthy').length;
      lines.push(`- **Load Balancer:** strategy=\`${loadBalancer.strategy}\`, ${healthyCount}/${loadBalancer.nodes.length} nodes healthy`);
    }
    lines.push('');
  }

  if (findings.length > 0) {
    lines.push('## Findings Queue', '| Priority | Confidence | Title | CVEs | Engines | EPSS | Snapshot |', '|---|---|---|---|---|---|---|');
    for (const f of [...findings].sort((a, b) => priority(b) - priority(a))) {
      const cv = (f.cves ?? []).map((c) => `${c.cveId} (${c.cwe})`).join(', ') || '—';
      lines.push(
        `| ${priority(f)} | ${escapeMdCell(f.confidence)} | ${escapeMdCell(f.title)} | ${escapeMdCell(cv)} | ${escapeMdCell((f.corroborating_engines ?? []).join(', '))} | ${f.epss ?? '—'} | ${escapeMdCell(f.snapshot_ref)} |`,
      );
      if (f.why_flagged) lines.push(`> ${String(f.why_flagged).replace(/\r?\n/g, '\n> ')}`);
    }
  }
  return lines.join('\n');
}

function toVex(findings: Finding[], cves: CveConfirmationRow[], simRuns: SimSessionRun[], selectedDevice: DossierDevice | null) {
  const simVulns = simRuns.flatMap((run) =>
    run.scenarios.map((sc) => ({
      'bom-ref': `sim-${run.id}-${sc.id}`,
      id: sc.cvePrecedent,
      description: `${sc.name} (${sc.cwe}) — ${sc.verdict}`,
      analysis: {
        state: 'exploitable',
        detail: `${run.mode} on ${sc.fixtureTarget} · Remediations: ${sc.remediationSteps.join(' ')}`,
      },
      ratings: [{ score: sc.cvss, method: 'CVSSv31' }],
    })),
  );

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      component: {
        type: 'firmware',
        name: selectedDevice ? `${selectedDevice.name}-${selectedDevice.transport}` : 'sentinelforge-fleet',
        version: 'assurance-aggregate',
      },
    },
    vulnerabilities: [
      ...cves.map((c) => ({
        'bom-ref': `cve-${c.cveId}`,
        id: c.cveId,
        description: `${c.title} — ${c.summary}`,
        analysis: {
          state: 'exploitable',
          detail: `${c.matchKind === 'sbom-direct' ? 'Direct SBOM match (published CVE)' : 'CWE class precedent (estimate)'} · ${c.cwe} · verified via ${c.verificationTest}`,
        },
        ratings: [{ score: c.cvss, method: 'CVSSv4' }],
      })),
      ...findings.map((f, i) => ({
        'bom-ref': f.id || `finding-${i}`,
        id: f.cves?.[0]?.cveId || f.emb3d || f.id || `finding-${i}`,
        description: f.title,
        analysis: {
          state: f.confidence === 'Confirmed' ? 'exploitable' : 'in_triage',
          detail: [f.why_flagged, f.snapshot_ref ? `repro: ${f.snapshot_ref}` : null].filter(Boolean).join(' — ') || undefined,
        },
        ratings: [
          ...(f.cvss_v4 !== null && f.cvss_v4 !== undefined ? [{ score: f.cvss_v4, method: 'CVSSv4' }] : []),
          ...(f.epss !== null && f.epss !== undefined ? [{ score: Math.round(f.epss * 10 * 10) / 10, method: 'EPSS' }] : []),
        ],
      })),
      ...simVulns,
    ],
  };
}

const SIM_RUN_PAGE = 10;
const SIM_SCENARIO_PREVIEW = 8;
const TEST_PAGE = 20;
const CVE_PAGE = 24;
const FINDING_PAGE = 30;

function LoadMore({ shown, total, step, label, onMore }: { shown: number; total: number; step: number; label: string; onMore: (next: number) => void }) {
  if (total <= shown) return null;
  return (
    <div className="sf-no-print" style={{ display: 'flex', justifyContent: 'center', padding: '2px 0' }}>
      <button
        type="button"
        className="sf-btn"
        style={{ fontSize: 12, padding: '6px 12px' }}
        onClick={() => onMore(shown + step)}
      >
        {label} ({total - shown} remaining)
      </button>
    </div>
  );
}

const SimRunCard = memo(function SimRunCard({ run }: { run: SimSessionRun }) {
  const [showAllScenarios, setShowAllScenarios] = useState(false);
  const scenarios = showAllScenarios ? run.scenarios : run.scenarios.slice(0, SIM_SCENARIO_PREVIEW);
  return (
    <div className="sf-report-card" style={{ borderRadius: 12, padding: '12px 14px', fontSize: 12.5 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
        <Badge tone={run.severity === 'critical' ? 'rose' : run.severity === 'high' ? 'amber' : 'cyan'}>
          {run.severity.toUpperCase()}
        </Badge>
        <Badge tone={run.mode === 'sandboxed-fixture' ? 'green' : 'violet'}>
          {run.mode === 'sandboxed-fixture' ? 'SAFE INTERNAL FIXTURE' : 'ATTESTED DIGITAL TWIN'}
        </Badge>
        <strong style={{ color: '#f8fafc' }}>{run.targetLabel}</strong>
        <span style={{ marginLeft: 'auto', fontSize: 11, color: '#94a3b8' }}>{fmtUtcDateTime(run.timestamp)}</span>
      </div>
      <div style={{ color: '#fda4af', marginTop: 6 }}>{run.verdict}</div>

      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 8, marginTop: 10 }}>
        {scenarios.map((sc) => (
          <div key={sc.id} className="sf-hw-card" style={{ padding: '10px 12px' }}>
            <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginBottom: 4 }}>
              <Badge tone={sc.severity === 'critical' ? 'rose' : sc.severity === 'high' ? 'amber' : 'gray'}>
                {sc.severity.toUpperCase()}
              </Badge>
              <Badge tone="violet">{sc.cwe}</Badge>
              <Badge tone="cyan">{sc.cvePrecedent}</Badge>
              <span style={{ marginLeft: 'auto', fontSize: 11, color: '#fda4af', fontWeight: 700 }}>CVSS {sc.cvss}</span>
            </div>
            <strong style={{ color: '#f8fafc', fontSize: 12.5 }}>{sc.name}</strong>
            <div style={{ fontSize: 11, color: '#67e8f9', marginTop: 2 }}>
              Target: <Code>{sc.fixtureTarget}</Code>
            </div>
            <div style={{ fontSize: 11.5, color: '#cbd5e1', marginTop: 4 }}>{sc.verdict}</div>
            {sc.stepsExecuted.length > 0 && (
              <details style={{ marginTop: 6 }}>
                <summary style={{ cursor: 'pointer', fontSize: 11, color: '#94a3b8' }}>
                  Terminal trace ({sc.stepsExecuted.length} lines)
                </summary>
                <ul style={{ margin: '4px 0 0', paddingLeft: 16, fontSize: 11, color: '#94a3b8', fontFamily: 'monospace' }}>
                  {sc.stepsExecuted.slice(0, 8).map((line, i) => (
                    <li key={i}>{line}</li>
                  ))}
                </ul>
              </details>
            )}
            <div style={{ marginTop: 6, fontSize: 11.5, color: '#6ee7b7' }}>
              <strong>Remediations:</strong>
              <ul style={{ margin: '3px 0 0', paddingLeft: 16, color: '#a7f3d0', lineHeight: 1.45 }}>
                {sc.remediationSteps.map((step) => (
                  <li key={step}>{step}</li>
                ))}
              </ul>
            </div>
          </div>
        ))}
      </div>
      {run.scenarios.length > SIM_SCENARIO_PREVIEW && (
        <div className="sf-no-print" style={{ marginTop: 8 }}>
          <button
            type="button"
            className="sf-btn"
            style={{ fontSize: 11, padding: '4px 10px' }}
            onClick={() => setShowAllScenarios((v) => !v)}
          >
            {showAllScenarios ? 'Collapse scenarios' : `Show all ${run.scenarios.length} scenarios`}
          </button>
        </div>
      )}
    </div>
  );
});

const SimulationsPage = memo(function SimulationsPage({ simRuns, tests }: { simRuns: SimSessionRun[]; tests: DeviceTestRecord[] }) {
  const [runLimit, setRunLimit] = useState(SIM_RUN_PAGE);
  const [testLimit, setTestLimit] = useState(TEST_PAGE);
  const visibleRuns = simRuns.slice(0, runLimit);
  const visibleTests = tests.slice(0, testLimit);
  return (
    <section aria-label="Simulated Attack Findings and Remediations">
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', marginBottom: 10 }}>
        <h2 style={{ margin: 0, fontSize: 14, letterSpacing: 1.3, color: '#c4b5fd' }}>
          SIMULATED ATTACK FINDINGS &amp; REMEDIATIONS · EXECUTED TESTS ({simRuns.length + tests.length})
        </h2>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <a href="/attacks" className="sf-btn" style={{ padding: '4px 10px', fontSize: 11.5 }}>
            Run Attack Simulator →
          </a>
          {simRuns.length > 0 && (
            <button type="button" className="sf-btn" style={{ padding: '4px 10px', fontSize: 11.5 }} onClick={() => clearSimRuns()}>
              Clear Local Simulations
            </button>
          )}
        </div>
      </div>

      {simRuns.length === 0 && tests.length === 0 ? (
        <Empty
          title="No attack simulations recorded yet"
          hint="Open the Safe Terminal Attack Simulator (/attacks) and run any fixture or twin scenario to generate findings and remediations here."
        />
      ) : (
        <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
          {visibleRuns.map((run) => (
            <SimRunCard key={run.id} run={run} />
          ))}
          <LoadMore shown={visibleRuns.length} total={simRuns.length} step={SIM_RUN_PAGE} label="Show more simulation batches" onMore={setRunLimit} />

          {visibleTests.map((t) => (
            <div key={t.id} className="sf-report-card" style={{ borderRadius: 10, padding: '10px 14px', fontSize: 12.5 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                <Badge tone={t.severity === 'critical' ? 'rose' : t.severity === 'high' ? 'amber' : 'cyan'}>
                  {t.severity.toUpperCase()}
                </Badge>
                <Badge tone="violet">{KIND_LABEL[t.kind]}</Badge>
                <b style={{ color: '#f8fafc' }}>{t.name}</b>
                <span style={{ marginLeft: 'auto', fontSize: 11, color: '#94a3b8' }}>{fmtUtcDateTime(t.createdAt)}</span>
              </div>
              <div style={{ color: '#6ee7b7', marginTop: 4 }}>Verdict: {t.verdict}</div>
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 5, alignItems: 'center' }}>
                {t.cvesConfirmed.map((c) => (
                  <Badge key={c.cveId} tone="cyan">
                    {c.cveId} ({c.cwe})
                  </Badge>
                ))}
                {t.sessionId && (
                  <a href={`/emulator?session=${encodeURIComponent(t.sessionId)}`} style={{ fontSize: 11, color: '#a5f3fc' }}>
                    Twin <Code>{t.sessionId.slice(0, 10)}</Code> →
                  </a>
                )}
              </div>
              {t.steps.length > 0 && (
                <ul style={{ margin: '6px 0 0', paddingLeft: 18, color: '#94a3b8', fontSize: 11.5, lineHeight: 1.5 }}>
                  {t.steps.slice(0, 5).map((st, idx) => (
                    <li key={idx}>{st}</li>
                  ))}
                </ul>
              )}
            </div>
          ))}
          <LoadMore shown={visibleTests.length} total={tests.length} step={TEST_PAGE} label="Show more executed tests" onMore={setTestLimit} />
        </div>
      )}
    </section>
  );
});

const CvesPage = memo(function CvesPage({
  cves,
  suggestedVerifyCves,
  signedIn,
}: {
  cves: CveConfirmationRow[];
  suggestedVerifyCves: { cveId: string; cwe: string; cvss: number }[];
  signedIn: boolean | null;
}) {
  const [cveLimit, setCveLimit] = useState(CVE_PAGE);
  const visibleCves = cves.slice(0, cveLimit);
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      {signedIn === true ? (
        <>
          <section aria-label="Correlated CVEs and zero-day class validation">
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8, flexWrap: 'wrap' }}>
              <h2 style={{ margin: 0, fontSize: 14, letterSpacing: 1.3, color: '#67e8f9' }}>
                CVE CORRELATIONS &amp; ZERO-DAY CWE VALIDATION ({cves.length})
              </h2>
              <a href="/radar" className="sf-btn" style={{ marginLeft: 'auto', padding: '3px 9px', fontSize: 11 }}>
                Open NVD CVE Radar →
              </a>
            </div>
            <p style={{ margin: '0 0 10px', fontSize: 11.5, color: '#94a3b8', lineHeight: 1.5 }}>
              CONFIRMED CVEs are published NVD identifiers matched from SBOM components (N-day) or correlated with a
              public CWE class precedent (severity-class estimate, not proof this device runs the vulnerable code).
            </p>
            {cves.length === 0 ? (
              <Empty
                title="No CVE correlations linked to this scope yet"
                hint="Run Zero-Day Hunter (/devices or /lab), Boundary Fuzzer (/emulator), or Attack Simulator (/attacks) to correlate SBOM CVEs and CWE zero-day precedents."
              />
            ) : (
              <>
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 10 }}>
                  {visibleCves.map((c) => (
                    <div
                      key={`${c.matchKind}-${c.cveId}`}
                      className="sf-report-card"
                      style={{ borderRadius: 12, padding: 12, borderColor: c.matchKind === 'sbom-direct' ? 'rgba(244,63,94,0.45)' : 'rgba(56,189,248,0.3)' }}
                    >
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginBottom: 4 }}>
                        <Badge tone={c.matchKind === 'sbom-direct' ? 'rose' : 'cyan'}>{c.cveId}</Badge>
                        <Badge tone="violet">{c.cwe}</Badge>
                        <Badge tone={c.matchKind === 'sbom-direct' ? 'rose' : 'amber'}>
                          {c.matchKind === 'sbom-direct' ? 'N-DAY SBOM · PUBLISHED CVE' : 'CWE CLASS PRECEDENT · ESTIMATE'}
                        </Badge>
                        {c.existsOnInternet === true && <Badge tone="green">VERIFIED ONLINE ✓</Badge>}
                        {c.existsOnInternet === false && <Badge tone="rose">NOT IN NVD · NOVEL CANDIDATE</Badge>}
                        <span style={{ marginLeft: 'auto', fontSize: 11, color: '#fda4af', fontWeight: 700 }}>
                          {c.cvssBasis === 'class-estimate'
                            ? `CVSS ≈${c.publishedScore ?? c.cvss} (class est.)`
                            : `CVSS ${c.publishedScore ?? c.cvss}`}
                        </span>
                      </div>
                      <strong style={{ color: '#f8fafc', fontSize: 12.5 }}>{c.title}</strong>
                      <div style={{ fontSize: 11, color: '#67e8f9', marginTop: 3 }}>Verified by: {c.verificationTest}</div>
                      <div style={{ fontSize: 11.5, color: '#94a3b8', marginTop: 4, lineHeight: 1.45 }}>{c.summary}</div>
                      {c.exploitationMechanics && (
                        <div style={{ fontSize: 11.5, color: '#fda4af', marginTop: 4, lineHeight: 1.45 }}>
                          <b>How Exploited:</b> {c.exploitationMechanics}
                        </div>
                      )}
                      {c.remediation && (
                        <div style={{ fontSize: 11.5, color: '#6ee7b7', marginTop: 3, lineHeight: 1.45 }}>
                          <b>Remediation:</b> {c.remediation}
                        </div>
                      )}
                      <div style={{ fontSize: 10.5, color: '#64748b', marginTop: 5 }}>
                        Linked: {c.linkedFindingIds.length} finding(s) · {c.linkedTestIds.length} test/attack run(s)
                      </div>
                    </div>
                  ))}
                </div>
                <div style={{ marginTop: 10 }}>
                  <LoadMore shown={visibleCves.length} total={cves.length} step={CVE_PAGE} label="Show more confirmed CVEs" onMore={setCveLimit} />
                </div>
              </>
            )}
          </section>

          {/* Interactive On-Demand Internet CVE & CVSS Verifier */}
          <div className="sf-no-print">
            <CveVerifyPanel suggestedCves={suggestedVerifyCves} title="Verify Any CVE or Zero-Day Online (NVD 2.0, MITRE & CIRCL)" />
          </div>
        </>
      ) : (
        <Empty
          title="Sign in to correlate confirmed CVEs"
          hint="Authenticate to load device CVE dossier records and verify advisories against NVD 2.0, MITRE, and CIRCL."
        />
      )}
    </div>
  );
});

const FindingsPage = memo(function FindingsPage({
  findings,
  signedIn,
  selfScan,
  loadBalancer,
}: {
  findings: Finding[];
  signedIn: boolean | null;
  selfScan: SelfScanReport | null;
  loadBalancer: LbStatusResponse | null;
}) {
  const [findingLimit, setFindingLimit] = useState(FINDING_PAGE);
  const visibleFindings = findings.slice(0, findingLimit);
  const pools = loadBalancer?.balancers?.length ? loadBalancer.balancers : loadBalancer ? [loadBalancer] : [];
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 18 }}>
      {signedIn === true ? (
        <>
          {/* Section 2: Platform Self-Audit & Load Balancer Summary (Authenticated) */}
          <section aria-label="Platform Self-Audit and Load Balancer Summary">
            <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8, flexWrap: 'wrap' }}>
              <h2 style={{ margin: 0, fontSize: 14, letterSpacing: 1.3, color: '#a855f7' }}>
                PLATFORM SELF-AUDIT &amp; LOAD BALANCER SUMMARY
              </h2>
              <a href="/telemetry" className="sf-btn" style={{ marginLeft: 'auto', padding: '4px 10px', fontSize: 11.5 }}>
                Open Live Ops Telemetry →
              </a>
            </div>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 10 }}>
              <div className="sf-hw-card">
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4 }}>
                  <strong style={{ color: '#f8fafc', fontSize: 12.5 }}>24/7 Security Self-Scanner</strong>
                  {selfScan && (
                    <Badge tone={selfScan.status === 'secure' ? 'green' : selfScan.status === 'warnings' ? 'amber' : 'rose'}>
                      {selfScan.status.toUpperCase()} · {selfScan.score}/100
                    </Badge>
                  )}
                </div>
                {selfScan ? (
                  <>
                    <div style={{ fontSize: 12, color: '#cbd5e1', lineHeight: 1.45 }}>{selfScan.processSummary}</div>
                    <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 4 }}>
                      {selfScan.checksPassed}/{selfScan.checksRun} checks passed · {selfScan.findings.filter((f) => f.status === 'open').length} open finding(s)
                    </div>
                  </>
                ) : (
                  <div style={{ fontSize: 12, color: '#94a3b8' }}>No self-scan snapshot yet — trigger one in /telemetry.</div>
                )}
              </div>

              <div className="sf-hw-card">
                <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 4, flexWrap: 'wrap' }}>
                  <strong style={{ color: '#f8fafc', fontSize: 12.5 }}>Application Load Balancer</strong>
                  {loadBalancer && <Badge tone="cyan">{loadBalancer.strategy}</Badge>}
                  {pools.length > 1 && <Badge tone="violet">{pools.length} layered pools</Badge>}
                </div>
                {loadBalancer ? (
                  <>
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                      {pools.flatMap((pool) =>
                        pool.nodes.slice(0, 16).map((n) => (
                          <Badge key={`${pool.id}-${n.id}`} tone={n.status === 'healthy' ? 'green' : n.status === 'degraded' ? 'amber' : 'rose'}>
                            {n.id}: {n.status} ({n.totalRequests} reqs)
                          </Badge>
                        ))
                      )}
                    </div>
                    {pools.length > 1 && (
                      <div style={{ fontSize: 11, color: '#94a3b8', marginTop: 4 }}>
                        {pools.map((pool) => `${pool.label ?? pool.id}: ${pool.strategy}`).join(' · ')}
                      </div>
                    )}
                  </>
                ) : (
                  <div style={{ fontSize: 12, color: '#94a3b8' }}>Load balancer telemetry loads when authenticated.</div>
                )}
              </div>
            </div>
          </section>

          {/* Section 4: Findings Queue (Authenticated) */}
          <section aria-label="Evidence-Backed Findings Queue">
            <h2 style={{ margin: '0 0 8px', fontSize: 14, letterSpacing: 1.3, color: '#e2e8f0' }}>
              EVIDENCE-BACKED FINDINGS QUEUE ({findings.length})
            </h2>
            {findings.length === 0 ? (
              <Empty title="No persisted findings in this device filter yet" hint="Upload a firmware image on /intake or click ⚡ Zero-Day on /devices to populate findings." />
            ) : (
              <>
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {visibleFindings.map((f) => (
                    <div key={f.id} className="sf-report-card" style={{ borderRadius: 10, padding: '10px 14px', fontSize: 13 }}>
                      <a href={`/findings/${f.id}`} style={{ color: '#fff', fontWeight: 700, textDecoration: 'none' }}>
                        {f.title}
                      </a>
                      <div style={{ marginTop: 4, display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        <Badge tone={f.confidence === 'Confirmed' ? 'green' : f.confidence === 'Likely' ? 'amber' : 'gray'}>{f.confidence.toUpperCase()}</Badge>
                        {(f.cves ?? []).map((c) => (
                          <Badge key={`${f.id}-${c.cveId}`} tone="cyan">
                            {c.cveId}
                          </Badge>
                        ))}
                        <span style={{ color: '#64748b', fontSize: 11.5 }}>{(f.corroborating_engines ?? []).join(' + ')}</span>
                        {f.snapshot_ref && <span style={{ color: '#22d3ee', fontSize: 11.5 }}>⎋ {f.snapshot_ref}</span>}
                      </div>
                      {f.why_flagged && <div style={{ color: '#94a3b8', marginTop: 4, fontSize: 12.5 }}>{f.why_flagged}</div>}
                    </div>
                  ))}
                </div>
                <div style={{ marginTop: 10 }}>
                  <LoadMore shown={visibleFindings.length} total={findings.length} step={FINDING_PAGE} label="Show more findings" onMore={setFindingLimit} />
                </div>
              </>
            )}
          </section>
        </>
      ) : (
        <Empty
          title="Sign in to view persisted findings and self-audit"
          hint="Authenticate to load platform self-scan diagnostics and device findings."
        />
      )}
    </div>
  );
});

const CommandsPage = memo(function CommandsPage() {
  return <ManualCommandPanel compact moduleKey="reports" />;
});

export default function Reports() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [dossier, setDossier] = useState<DossierResponse | null>(null);
  const [selfScan, setSelfScan] = useState<SelfScanReport | null>(null);
  const [loadBalancer, setLoadBalancer] = useState<LbStatusResponse | null>(null);
  const [simRuns, setSimRuns] = useState<SimSessionRun[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [fallbackFindings, setFallbackFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [auditBusy, setAuditBusy] = useState(false);
  const [err, setErr] = useState('');
  const hydrated = useHydrated();
  const [generatedAt, setGeneratedAt] = useState('');
  const aliveRef = useRef(true);
  const dossierSeqRef = useRef(0);

  useEffect(() => {
    setGeneratedAt(fmtUtcDateTime(Date.now()));
  }, []);

  useEffect(() => {
    aliveRef.current = true;
    setSimRuns(getSimRuns());
    const unsub = subscribeSimRuns(() => {
      if (aliveRef.current) setSimRuns(getSimRuns());
    });
    return () => {
      aliveRef.current = false;
      unsub();
    };
  }, []);

  const loadDossier = async (targetDevId = deviceId) => {
    const seq = ++dossierSeqRef.current;
    setLoading(true);
    setErr('');
    try {
      const q = targetDevId ? `?deviceId=${encodeURIComponent(targetDevId)}` : '';
      const [r, ssRes, lbRes] = await Promise.all([
        apiFetch(`/v1/ops/reports/dossier${q}`),
        apiFetch('/v1/ops/self-scan/status').catch(() => null),
        apiFetch('/v1/ops/load-balancer/status').catch(() => null),
      ]);
      if (!aliveRef.current || seq !== dossierSeqRef.current) return;

      if (ssRes && ssRes.ok) {
        const ssJson = (await ssRes.json()) as SelfScanStatusResponse;
        if (aliveRef.current) setSelfScan(ssJson.lastScan ?? null);
      }
      if (lbRes && lbRes.ok) {
        const lbJson = (await lbRes.json()) as LbStatusResponse;
        if (aliveRef.current) setLoadBalancer(lbJson);
      }

      if (r.ok) {
        const j = (await r.json()) as DossierResponse;
        if (aliveRef.current && seq === dossierSeqRef.current) {
          setDossier(j);
          if (j.platformSecurity?.selfScan) setSelfScan(j.platformSecurity.selfScan);
          if (j.platformSecurity?.loadBalancer) setLoadBalancer(j.platformSecurity.loadBalancer);
        }
        return;
      }
      const fr = await apiFetch('/v1/findings?limit=500');
      if (!aliveRef.current || seq !== dossierSeqRef.current) return;
      if (!fr.ok) throw new Error(`HTTP ${r.status}`);
      const fj = ((await fr.json()).findings ?? []) as Finding[];
      if (aliveRef.current && seq === dossierSeqRef.current) setFallbackFindings(fj);
    } catch (e) {
      if (aliveRef.current && seq === dossierSeqRef.current) setErr((e as Error).message);
    } finally {
      if (aliveRef.current && seq === dossierSeqRef.current) setLoading(false);
    }
  };

  useEffect(() => {
    (async () => {
      const tok = await getAccess();
      if (!aliveRef.current) return;
      if (!tok) {
        setSignedIn(false);
        return;
      }
      setSignedIn(true);
      const qs = new URLSearchParams(window.location.search);
      const qDev = qs.get('deviceId') ?? '';
      setDeviceId(qDev);
      await loadDossier(qDev);
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const findings = dossier?.findings ?? fallbackFindings;
  const cves = dossier?.confirmedCves ?? [];
  const tests = dossier?.testsAndAttacks ?? [];
  const devices = dossier?.devices ?? [];
  const selectedDevice = dossier?.selectedDevice ?? null;

  const totalSimScenarios = useMemo(() => simRuns.reduce((n, r) => n + r.scenarios.length, 0), [simRuns]);
  const totalSimulationsCount = (dossier?.summary.testsAndAttacksExecuted ?? 0) + simRuns.length;

  const suggestedVerifyCves = useMemo(() => {
    const combined = [
      ...cves.map((c) => ({ cveId: c.cveId, cwe: c.cwe, cvss: c.publishedScore ?? c.cvss })),
      ...simRuns.flatMap((r) => r.cves.map((c) => ({ cveId: c.cveId, cwe: c.cwe, cvss: c.cvss }))),
    ];
    return combined.filter((c, i, arr) => arr.findIndex((x) => x.cveId === c.cveId) === i);
  }, [cves, simRuns]);

  const stamp = () => new Date().toISOString().slice(0, 10);
  const hasAnyExportData = findings.length > 0 || cves.length > 0 || tests.length > 0 || simRuns.length > 0;

  // Stable page descriptors: memoized sub-pages bail out of re-rendering when
  // unrelated Reports state (loading/auditBusy/err) changes.
  const reportPages = useMemo<WorkspaceSubPage[]>(
    () => [
      {
        id: 'simulations',
        label: 'Simulations & Tests',
        badge: simRuns.length + tests.length,
        summary: 'Sandboxed terminal attack runs, attested digital twin tests, and generated remediations.',
        render: () => <SimulationsPage simRuns={simRuns} tests={tests} />,
      },
      {
        id: 'cves',
        label: 'CVE & Zero-Day Verify',
        badge: cves.length,
        summary: 'SBOM-matched published NVD CVEs, CWE class precedent estimates, exploitation mechanics, and live NVD/MITRE verifier.',
        render: () => <CvesPage cves={cves} suggestedVerifyCves={suggestedVerifyCves} signedIn={signedIn} />,
      },
      {
        id: 'findings',
        label: 'Findings & Self-Audit',
        badge: findings.length,
        summary: 'Platform 24/7 security self-audit, load balancer health, and persisted evidence-backed firmware findings.',
        render: () => (
          <FindingsPage findings={findings} signedIn={signedIn} selfScan={selfScan} loadBalancer={loadBalancer} />
        ),
      },
      {
        id: 'commands',
        label: 'CLI & Manual Verify',
        summary: 'Copyable curl, CycloneDX VEX, and dossier verification commands to reproduce every export manually.',
        render: () => <CommandsPage />,
      },
    ],
    [simRuns, tests, cves, suggestedVerifyCves, signedIn, findings, selfScan, loadBalancer],
  );

  return (
    <motion.div initial={false} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45 }}>
      <ProcessBanner
        moduleTag="ASSURANCE & CVE REPORT ENGINE"
        title="Simulated Attack Remediations, Live CVE Verification & Audit Exports"
        summary="Unites local & attested terminal attack simulations with Postgres findings, online NVD/MITRE/CIRCL CVE verification, SIEM integrity, and 24/7 Self-Scanner posture into portable compliance exports."
        engines={['Attack Sim Bridge', 'NVD/MITRE/CIRCL', 'CycloneDX VEX 1.5', '24/7 Self-Audit']}
        inputsLabel="simSessionStore terminal batches, org findings, NVD/CIRCL CVE lookups & self-scan state"
        outputsLabel="Markdown (.md), Full JSON, CycloneDX VEX 1.5, Enterprise Audit & Print/PDF"
        steps={[
          { label: 'Simulation Continuity', detail: 'Loads recorded terminal simulations immediately from simSessionStore, even before sign-in.' },
          { label: 'Dossier Enrichment', detail: 'When authenticated, merges Postgres findings, device test records, and 24/7 self-scan telemetry.' },
          { label: 'Online CVE Check', detail: 'Verifies CVE/CVSS IDs online or supplies conceptual exploitation & remediation for novel zero-days.' },
          { label: 'Portable Export', detail: 'Outputs Markdown, JSON, CycloneDX VEX 1.5, Enterprise Audit, and print-formatted PDF.' },
        ]}
      />

      <div className="sf-report-shell">
        {/* Non-blocking sign-in CTA banner when signed out */}
        {signedIn === false && (
          <div
            role="status"
            className="sf-glass"
            style={{
              borderRadius: 12,
              padding: '12px 14px',
              marginBottom: 14,
              borderColor: 'rgba(34,211,238,0.32)',
              display: 'flex',
              gap: 12,
              flexWrap: 'wrap',
              alignItems: 'center',
              justifyContent: 'space-between',
            }}
          >
            <div style={{ fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.5 }}>
              <strong style={{ color: '#67e8f9' }}>Local Simulation Report Active:</strong> Simulated attack findings and remediations below are ready for Markdown, JSON, and Print/PDF export. Sign in to merge Postgres findings, online NVD/CIRCL CVE checks, and 24/7 Self-Scanner posture.
            </div>
            <a className="sf-btn sf-btn-accent" href="/login">
              Sign in for Full Dossier →
            </a>
          </div>
        )}

        {/* Scope & Export Action Bar */}
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 14 }}>
          {signedIn === true && (
            <>
              <select
                className="sf-input"
                aria-label="Filter report by device"
                value={deviceId}
                onChange={(e) => {
                  const next = e.target.value;
                  setDeviceId(next);
                  void loadDossier(next);
                }}
                style={{ maxWidth: 250, fontSize: 12.5 }}
              >
                <option value="">All Fleet Devices ({devices.length})</option>
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.transport.toUpperCase()})
                  </option>
                ))}
              </select>
              <button type="button" className="sf-btn" disabled={loading} onClick={() => void loadDossier(deviceId)}>
                {loading ? 'Refreshing…' : '⟳ Refresh Dossier'}
              </button>
            </>
          )}
          <button
            type="button"
            className="sf-btn sf-btn-accent"
            disabled={!hasAnyExportData}
            onClick={() =>
              download(
                `sentinelforge-report-${stamp()}.md`,
                toMarkdown({ findings, cves, tests, simRuns, selectedDevice, selfScan, loadBalancer }),
                'text/markdown',
              )
            }
          >
            Markdown (.md)
          </button>
          <button
            type="button"
            className="sf-btn"
            disabled={!hasAnyExportData}
            onClick={() =>
              download(
                `sentinelforge-dossier-${stamp()}.json`,
                JSON.stringify({ dossier, simRuns, findings, selfScan, loadBalancer }, null, 2),
                'application/json',
              )
            }
          >
            Full JSON
          </button>
          <button
            type="button"
            className="sf-btn"
            disabled={!hasAnyExportData}
            onClick={() =>
              download(
                `sentinelforge-vex-${stamp()}.json`,
                JSON.stringify(toVex(findings, cves, simRuns, selectedDevice), null, 2),
                'application/json',
              )
            }
          >
            CycloneDX VEX 1.5
          </button>
          {signedIn === true && (
            <button
              type="button"
              className="sf-btn"
              disabled={auditBusy}
              onClick={async () => {
                if (auditBusy) return;
                setAuditBusy(true);
                setErr('');
                try {
                  const [siem, wd] = await Promise.all([
                    apiFetch('/v1/ops/siem/stream?limit=50').then((r) => (r.ok ? r.json() : null)).catch(() => null),
                    apiFetch('/v1/ops/watchdog/status').then((r) => (r.ok ? r.json() : null)).catch(() => null),
                  ]);
                  if (!aliveRef.current) return;
                  const summary = [
                    toMarkdown({ findings, cves, tests, simRuns, selectedDevice, selfScan, loadBalancer }),
                    '',
                    '## Enterprise Security & Compliance Telemetry',
                    `- SIEM Audit Hash Chain: ${siem?.chain?.intact ? `INTACT (${siem.chain.checked} entries)` : 'UNVERIFIED'}`,
                    `- Watchdog Health: ${wd ? `${wd.healthy ? 'HEALTHY' : 'INCIDENT'} (p95 ${wd.metrics?.p95LatencyMs ?? 0}ms, loop p99 ${wd.metrics?.eventLoopLagP99Ms ?? 0}ms)` : 'N/A'}`,
                  ].join('\n');
                  download(`sentinelforge-enterprise-audit-${stamp()}.md`, summary, 'text/markdown');
                } catch (e) {
                  if (aliveRef.current) setErr(e instanceof Error ? e.message : String(e));
                } finally {
                  if (aliveRef.current) setAuditBusy(false);
                }
              }}
            >
              {auditBusy ? 'Exporting Audit…' : 'Enterprise Audit (.md)'}
            </button>
          )}
          <button type="button" className="sf-btn" onClick={() => window.print()}>
            Print / PDF
          </button>
          <button
            type="button"
            className="sf-btn"
            disabled={!hasAnyExportData}
            onClick={() =>
              download(
                `sentinelforge-dossier-${stamp()}.html`,
                toPrintHtmlDossier({ findings, cves, tests, simRuns, selectedDevice, selfScan, loadBalancer, dossier }),
                'text/html',
              )
            }
          >
            Print HTML Dossier
          </button>
        </div>

        {/* Dedicated Print-Only Executive Document Masthead (Rendered in A4 PDF exports) */}
        <header className="sf-print-only sf-print-masthead">
          <div>
            <div className="sf-print-eyebrow">SentinelForge v3 · Authorized Firmware Assurance Dossier</div>
            <h1 className="sf-print-title">
              {selectedDevice ? `${selectedDevice.name} (${selectedDevice.transport.toUpperCase()})` : 'Enterprise Hardware & Firmware Security Report'}
            </h1>
            <p className="sf-print-meta">
              {generatedAt ? `Generated ${generatedAt}` : 'Live Audit Record'} · Scope:{' '}
              {selectedDevice ? selectedDevice.id : `Fleet (${devices.length} devices)`}
              {hydrated ? '' : ' · Syncing'}
            </p>
          </div>
          <div className="sf-print-seal">
            <span className="sf-print-classif">CONFIDENTIAL · AUDIT RECORD</span>
            <span>Self-Scan: {selfScan ? `${selfScan.score}/100 (${selfScan.status.toUpperCase()})` : 'Standby'}</span>
            <span>SIEM Chain: {dossier?.summary.siemChainIntact ? `INTACT (${dossier.summary.siemChecked})` : 'Standby'}</span>
          </div>
        </header>

        {err && (
          <p role="alert" style={{ color: '#f87171', fontSize: 13 }}>
            {err}
          </p>
        )}

        {/* Executive Summary KPI Strip */}
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(155px, 1fr))', gap: 10, marginBottom: 18 }}>
          <div className="sf-hw-card">
            <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>ATTACK SIMULATIONS</span>
            <strong style={{ fontSize: 20, color: '#c4b5fd' }}>{totalSimulationsCount}</strong>
            <span style={{ fontSize: 11, color: '#64748b' }}>
              {simRuns.length} terminal batch(es) · {totalSimScenarios} scenario(s)
            </span>
          </div>
          <div className="sf-hw-card">
            <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>CONFIRMED FINDINGS</span>
            <strong style={{ fontSize: 20, color: '#fda4af' }}>{dossier?.summary.confirmedFindings ?? 0}</strong>
            <span style={{ fontSize: 11, color: '#64748b' }}>of {dossier?.summary.totalFindings ?? findings.length} finding(s)</span>
          </div>
          <div className="sf-hw-card">
            <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>CVE CORRELATIONS</span>
            <strong style={{ fontSize: 20, color: '#67e8f9' }}>
              {dossier ? dossier.summary.totalConfirmedCves : suggestedVerifyCves.length}
            </strong>
            <span style={{ fontSize: 11, color: '#64748b' }}>
              {dossier
                ? `${dossier.summary.sbomDirectCves} SBOM-matched · ${dossier.summary.precedentZeroDayCves} class precedent (est.)`
                : 'CWE/CVE simulation precedents'}
            </span>
          </div>
          <div className="sf-hw-card">
            <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>SELF-SCAN POSTURE</span>
            <strong
              style={{
                fontSize: 20,
                color: selfScan ? (selfScan.status === 'secure' ? '#6ee7b7' : selfScan.status === 'warnings' ? '#fcd34d' : '#fda4af') : '#94a3b8',
              }}
            >
              {selfScan ? `${selfScan.score}/100` : signedIn ? 'PENDING' : 'SIGN IN'}
            </strong>
            <span style={{ fontSize: 11, color: '#64748b' }}>
              {selfScan ? `${selfScan.status.toUpperCase()} · ${selfScan.checksPassed}/${selfScan.checksRun} passed` : '24/7 platform self-audit'}
            </span>
          </div>
          <div className="sf-hw-card">
            <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>SIEM HASH CHAIN</span>
            <strong style={{ fontSize: 20, color: dossier?.summary.siemChainIntact ? '#6ee7b7' : '#94a3b8' }}>
              {dossier ? (dossier.summary.siemChainIntact ? 'INTACT' : 'ALERT') : 'STANDBY'}
            </strong>
            <span style={{ fontSize: 11, color: '#64748b' }}>
              {dossier ? `${dossier.summary.siemChecked} entries verified` : 'Authenticated telemetry'}
            </span>
          </div>
        </div>

        <CloudArchivePanel
          defaultTitle={selectedDevice ? `${selectedDevice.name} Security Report` : 'Fleet Security & Compliance Dossier'}
          defaultRiskScore={selfScan ? Math.max(0, 100 - selfScan.score) : dossier?.summary.confirmedFindings ? 72 : 20}
          defaultFindingsCount={dossier?.summary.totalFindings ?? findings.length}
          defaultCvesCount={dossier ? dossier.summary.totalConfirmedCves : suggestedVerifyCves.length}
          defaultSummary={`Archived dossier snapshot (${totalSimulationsCount} simulations, ${dossier?.summary.confirmedFindings ?? 0} confirmed findings).`}
          getPayload={() => ({
            deviceId: selectedDevice?.id ?? null,
            findingsCount: findings.length,
            simRunsCount: simRuns.length,
            selfScanScore: selfScan?.score ?? null,
            siemChainIntact: dossier?.summary.siemChainIntact ?? null,
          })}
        />

        <MultiPageWorkspace
          printAll
          label="Report dossier pages"
          pages={reportPages}
        />
      </div>
    </motion.div>
  );
}
