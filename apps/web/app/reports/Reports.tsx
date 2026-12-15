'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { Badge, Card, Code, Empty, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import CveVerifyPanel from '../components/CveVerifyPanel';
import { apiFetch, getAccess } from '../lib/auth';
import { priority } from '../lib/scoring';
import { fmtUtcDateTime } from '../lib/time';

// Enterprise Assurance Reports: correlates SBOM N-day CVEs & CWE-precedent
// zero-day confirmations with full per-device test & attack execution logs,
// exporting Markdown narrative, raw JSON, CycloneDX VEX 1.5, and Enterprise Audit.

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
  cvss: number;
  title: string;
  verificationTest: string;
  summary: string;
  exploitationMechanics?: string;
  remediation?: string;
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
    confirmedZeroDays: number;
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

function escapeMdCell(value: string | null | undefined): string {
  return String(value ?? '—')
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\r?\n/g, ' ');
}

function toMarkdown(
  findings: Finding[],
  cves: CveConfirmationRow[],
  tests: DeviceTestRecord[],
  selectedDevice: DossierDevice | null,
): string {
  const header = selectedDevice
    ? `# SentinelForge Device Assurance Report — ${selectedDevice.name} (${selectedDevice.transport.toUpperCase()})`
    : '# SentinelForge Fleet Findings & Zero-Day Assurance Report';
  const lines = [
    header,
    `_Generated ${fmtUtcDateTime(Date.now())} — ${findings.length} finding(s), ${cves.length} confirmed CVE reference(s), ${tests.length} test/attack run(s)_`,
    '',
  ];

  if (cves.length > 0) {
    lines.push('## Confirmed CVEs & Zero-Day Benchmarks', '| CVE | CWE | Internet Check | Classification | CVSS | Verified By | Finding / Class |', '|---|---|---|---|---|---|---|');
    for (const c of cves) {
      const kind = c.matchKind === 'sbom-direct' ? 'N-Day SBOM Match' : 'Zero-Day (CWE Precedent)';
      const inet = c.existsOnInternet === true ? `Verified (${c.verificationSource ?? 'live'})` : c.existsOnInternet === false ? 'Not in NVD (Novel 0-Day)' : 'Cached/Offline';
      lines.push(
        `| ${escapeMdCell(c.cveId)} | ${escapeMdCell(c.cwe)} | ${inet} | ${kind} | ${c.publishedScore ?? c.cvss} | ${escapeMdCell(c.verificationTest)} | ${escapeMdCell(c.title)} |`,
      );
      if (c.exploitationMechanics) lines.push(`> **Exploitation Mechanics:** ${c.exploitationMechanics.replace(/\r?\n/g, ' ')}`);
      if (c.remediation) lines.push(`> **Remediation:** ${c.remediation.replace(/\r?\n/g, ' ')}`);
    }
    lines.push('');
  }

  if (tests.length > 0) {
    lines.push('## Executed Tests & Simulated Attacks', '| Time | Module | Test / Scenario | Severity | Verdict | Confirmed CVEs |', '|---|---|---|---|---|---|');
    for (const t of tests) {
      const cvList = t.cvesConfirmed.map((x) => x.cveId).join(', ') || '—';
      lines.push(
        `| ${escapeMdCell(fmtUtcDateTime(t.createdAt))} | ${escapeMdCell(KIND_LABEL[t.kind])} | ${escapeMdCell(t.name)} | ${t.severity.toUpperCase()} | ${escapeMdCell(t.verdict)} | ${escapeMdCell(cvList)} |`,
      );
    }
    lines.push('');
  }

  lines.push('## Findings Queue', '| Priority | Confidence | Title | CVEs | Engines | EPSS | Snapshot |', '|---|---|---|---|---|---|---|');
  for (const f of [...findings].sort((a, b) => priority(b) - priority(a))) {
    const cv = (f.cves ?? []).map((c) => `${c.cveId} (${c.cwe})`).join(', ') || '—';
    lines.push(
      `| ${priority(f)} | ${escapeMdCell(f.confidence)} | ${escapeMdCell(f.title)} | ${escapeMdCell(cv)} | ${escapeMdCell((f.corroborating_engines ?? []).join(', '))} | ${f.epss ?? '—'} | ${escapeMdCell(f.snapshot_ref)} |`,
    );
    if (f.why_flagged) lines.push(`> ${String(f.why_flagged).replace(/\r?\n/g, '\n> ')}`);
  }
  return lines.join('\n');
}

function toVex(findings: Finding[], cves: CveConfirmationRow[], selectedDevice: DossierDevice | null) {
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
          detail: `${c.matchKind === 'sbom-direct' ? 'Direct SBOM match' : 'Zero-Day CWE precedent'} · ${c.cwe} · verified via ${c.verificationTest}`,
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
    ],
  };
}

export default function Reports() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [dossier, setDossier] = useState<DossierResponse | null>(null);
  const [deviceId, setDeviceId] = useState('');
  const [fallbackFindings, setFallbackFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [auditBusy, setAuditBusy] = useState(false);
  const [err, setErr] = useState('');
  const aliveRef = useRef(true);
  const dossierSeqRef = useRef(0);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  const loadDossier = async (targetDevId = deviceId) => {
    const seq = ++dossierSeqRef.current;
    setLoading(true);
    setErr('');
    try {
      const q = targetDevId ? `?deviceId=${encodeURIComponent(targetDevId)}` : '';
      const r = await apiFetch(`/v1/ops/reports/dossier${q}`);
      if (!aliveRef.current || seq !== dossierSeqRef.current) return;
      if (r.ok) {
        const j = (await r.json()) as DossierResponse;
        if (aliveRef.current && seq === dossierSeqRef.current) setDossier(j);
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

  const suggestedVerifyCves = useMemo(
    () => cves.map((c) => ({ cveId: c.cveId, cwe: c.cwe, cvss: c.publishedScore ?? c.cvss })),
    [cves],
  );

  // Filename stamp computed on download click so SSR render never depends on clock date.
  const stamp = () => new Date().toISOString().slice(0, 10);

  return (
    <motion.div initial={false} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.45 }}>
      <ProcessBanner
        moduleTag="ASSURANCE & CVE REPORT ENGINE"
        title="Live Internet CVE Verification, Zero-Day Evidence & Audit Exports"
        summary="Aggregates every finding, firmware SBOM banner match, attack-simulator kill chain, emulator fuzz crash, and device lab probe into one tamper-evident compliance dossier checked online against NVD 2.0 & CIRCL."
        engines={['NVD 2.0 + CIRCL Live', 'CycloneDX VEX 1.5', 'SIEM Hash Chain', 'Markdown / PDF']}
        steps={[
          { label: 'Device Aggregation', detail: 'Scopes findings, linked firmware artifacts, and attack/fuzz sessions to one device or full fleet.' },
          { label: 'Internet CVE Check', detail: 'Confirms whether generated CVE/CVSS IDs exist in NVD 2.0 / CIRCL or are novel zero-days.' },
          { label: 'Threat & Remediation', detail: 'Provides exact CWE exploitation mechanics and compile/protocol patches for every issue.' },
          { label: 'Portable Export', detail: 'Outputs CycloneDX VEX 1.5, Enterprise Audit Markdown, full JSON dossiers, or print-ready PDFs.' },
        ]}
      />
      <Card style={{ marginTop: 0 }}>
        {signedIn === false ? (
          <div style={{ textAlign: 'center' }}>
            <p style={{ color: '#94a3b8' }}>Sign in to export device CVE confirmations, test logs, and findings.</p>
            <a className="sf-btn sf-btn-accent" href="/login">Sign in</a>
          </div>
        ) : (
          <>
            {/* Device Scope & Export Action Bar */}
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 14 }}>
              <select
                className="sf-input"
                aria-label="filter report by device"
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
              <button className="sf-btn" disabled={loading} onClick={() => void loadDossier(deviceId)}>
                {loading ? 'Refreshing…' : '⟳ Refresh Dossier'}
              </button>
              <button
                className="sf-btn sf-btn-accent"
                disabled={findings.length === 0 && cves.length === 0 && tests.length === 0}
                onClick={() => download(`sentinelforge-report-${stamp()}.md`, toMarkdown(findings, cves, tests, selectedDevice), 'text/markdown')}
              >
                Markdown (.md)
              </button>
              <button
                className="sf-btn"
                onClick={() =>
                  download(
                    `sentinelforge-dossier-${stamp()}.json`,
                    JSON.stringify(dossier ?? { findings }, null, 2),
                    'application/json',
                  )
                }
              >
                Full JSON
              </button>
              <button
                className="sf-btn"
                onClick={() =>
                  download(
                    `sentinelforge-vex-${stamp()}.json`,
                    JSON.stringify(toVex(findings, cves, selectedDevice), null, 2),
                    'application/json',
                  )
                }
              >
                CycloneDX VEX 1.5
              </button>
              <button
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
                      toMarkdown(findings, cves, tests, selectedDevice),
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
              <button className="sf-btn" onClick={() => window.print()}>Print / PDF</button>
            </div>

            {err && <p style={{ color: '#f87171', fontSize: 13 }}>{err}</p>}

            {/* Executive Summary KPI Strip */}
            {dossier && (
              <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(155px, 1fr))', gap: 10, marginBottom: 16 }}>
                <div className="sf-hw-card">
                  <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>CONFIRMED ZERO-DAYS</span>
                  <strong style={{ fontSize: 20, color: '#fda4af' }}>{dossier.summary.confirmedZeroDays}</strong>
                  <span style={{ fontSize: 11, color: '#64748b' }}>of {dossier.summary.totalFindings} finding(s)</span>
                </div>
                <div className="sf-hw-card">
                  <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>CONFIRMED CVEs</span>
                  <strong style={{ fontSize: 20, color: '#67e8f9' }}>{dossier.summary.totalConfirmedCves}</strong>
                  <span style={{ fontSize: 11, color: '#64748b' }}>
                    {dossier.summary.sbomDirectCves} SBOM · {dossier.summary.precedentZeroDayCves} CWE Precedent
                  </span>
                </div>
                <div className="sf-hw-card">
                  <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>TESTS &amp; ATTACKS</span>
                  <strong style={{ fontSize: 20, color: '#c4b5fd' }}>{dossier.summary.testsAndAttacksExecuted}</strong>
                  <span style={{ fontSize: 11, color: '#64748b' }}>{dossier.summary.attacksExecuted} attack/fuzz runs</span>
                </div>
                <div className="sf-hw-card">
                  <span style={{ fontSize: 10.5, color: '#94a3b8', letterSpacing: 1 }}>SIEM HASH CHAIN</span>
                  <strong style={{ fontSize: 20, color: dossier.summary.siemChainIntact ? '#6ee7b7' : '#f87171' }}>
                    {dossier.summary.siemChainIntact ? 'INTACT' : 'ALERT'}
                  </strong>
                  <span style={{ fontSize: 11, color: '#64748b' }}>{dossier.summary.siemChecked} entries verified</span>
                </div>
              </div>
            )}

            {/* Section 1: Confirmed CVEs & Zero-Day Benchmarks */}
            <div style={{ marginBottom: 18 }}>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginBottom: 8 }}>
                <h3 style={{ margin: 0, fontSize: 13.5, letterSpacing: 1.4, color: '#67e8f9' }}>
                  CONFIRMED CVEs &amp; ZERO-DAY CWE VALIDATION ({cves.length})
                </h3>
                <a href="/radar" className="sf-btn" style={{ marginLeft: 'auto', padding: '3px 9px', fontSize: 11 }}>
                  Open NVD CVE Radar →
                </a>
              </div>
              {cves.length === 0 ? (
                <Empty
                  title="No CVE confirmations linked to this scope yet"
                  hint="Run Zero-Day Hunter (/devices or /lab), Boundary Fuzzer (/emulator), or Attack Simulator (/attacks) to correlate SBOM CVEs and CWE zero-day precedents."
                />
              ) : (
                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(290px, 1fr))', gap: 10 }}>
                  {cves.map((c) => (
                    <div
                      key={`${c.matchKind}-${c.cveId}`}
                      className="sf-glass"
                      onPointerMove={glassGlow}
                      style={{ borderRadius: 12, padding: 12, borderColor: c.matchKind === 'sbom-direct' ? 'rgba(244,63,94,0.45)' : 'rgba(56,189,248,0.3)' }}
                    >
                      <div style={{ display: 'flex', gap: 6, alignItems: 'center', flexWrap: 'wrap', marginBottom: 4 }}>
                        <Badge tone={c.matchKind === 'sbom-direct' ? 'rose' : 'cyan'}>{c.cveId}</Badge>
                        <Badge tone="violet">{c.cwe}</Badge>
                        <Badge tone={c.confirmedZeroDay ? 'amber' : 'rose'}>
                          {c.confirmedZeroDay ? 'ZERO-DAY PRECEDENT' : 'N-DAY SBOM'}
                        </Badge>
                        {c.existsOnInternet === true && <Badge tone="green">NVD ONLINE ✓</Badge>}
                        {c.existsOnInternet === false && <Badge tone="rose">NOT IN NVD · NOVEL 0-DAY</Badge>}
                        <span style={{ marginLeft: 'auto', fontSize: 11, color: '#fda4af', fontWeight: 700 }}>CVSS {c.publishedScore ?? c.cvss}</span>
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
              )}
            </div>

            {/* Section 2: Executed Tests & Simulated Attacks Ledger */}
            <div style={{ marginBottom: 18 }}>
              <h3 style={{ margin: '0 0 8px', fontSize: 13.5, letterSpacing: 1.4, color: '#c4b5fd' }}>
                EXECUTED TESTS &amp; SIMULATED ATTACKS ON DEVICE ({tests.length})
              </h3>
              {tests.length === 0 ? (
                <Empty
                  title="No device test or attack runs recorded in this scope"
                  hint="Execute scenarios in /attacks, fuzz a twin in /emulator, or run a Zero-Day Hunt / Lab Probe to populate the chronological audit trail."
                />
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                  {tests.map((t) => (
                    <div key={t.id} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: '10px 14px', fontSize: 12.5 }}>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                        <Badge tone={t.severity === 'critical' ? 'rose' : t.severity === 'high' ? 'amber' : 'cyan'}>
                          {t.severity.toUpperCase()}
                        </Badge>
                        <Badge tone="violet">{KIND_LABEL[t.kind]}</Badge>
                        <b style={{ color: '#f8fafc' }}>{t.name}</b>
                        <span style={{ marginLeft: 'auto', fontSize: 11, color: '#64748b' }}>{fmtUtcDateTime(t.createdAt)}</span>
                      </div>
                      <div style={{ color: '#6ee7b7', marginTop: 4 }}>Verdict: {t.verdict}</div>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 5, alignItems: 'center' }}>
                        {t.cvesConfirmed.map((c) => (
                          <Badge key={c.cveId} tone="cyan">{c.cveId} ({c.cwe})</Badge>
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
                </div>
              )}
            </div>

            {/* Interactive On-Demand Internet CVE & CVSS Verifier */}
            <CveVerifyPanel
              suggestedCves={suggestedVerifyCves}
              title="VERIFY ANY CVE / ZERO-DAY FINDING ONLINE (NVD 2.0 + CIRCL)"
            />

            {/* Section 3: Findings Queue */}
            <h3 style={{ margin: '0 0 8px', fontSize: 13.5, letterSpacing: 1.4, color: '#e2e8f0' }}>
              EVIDENCE-BACKED FINDINGS QUEUE ({findings.length})
            </h3>
            {findings.length === 0 ? (
              <Empty title="No persisted findings in this device filter yet" hint="Upload a firmware image on /intake or click ⚡ Zero-Day on /devices to populate findings." />
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {findings.map((f) => (
                  <div key={f.id} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 10, padding: '10px 14px', fontSize: 13 }}>
                    <a href={`/findings/${f.id}`} style={{ color: '#fff', fontWeight: 700, textDecoration: 'none' }}>{f.title}</a>
                    <div style={{ marginTop: 4, display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                      <Badge tone={f.confidence === 'Confirmed' ? 'green' : f.confidence === 'Likely' ? 'amber' : 'gray'}>{f.confidence.toUpperCase()}</Badge>
                      {(f.cves ?? []).map((c) => (
                        <Badge key={c.cveId} tone="cyan">{c.cveId}</Badge>
                      ))}
                      <span style={{ color: '#64748b', fontSize: 11.5 }}>{(f.corroborating_engines ?? []).join(' + ')}</span>
                      {f.snapshot_ref && <span style={{ color: '#22d3ee', fontSize: 11.5 }}>⎋ {f.snapshot_ref}</span>}
                    </div>
                    {f.why_flagged && <div style={{ color: '#94a3b8', marginTop: 4, fontSize: 12.5 }}>{f.why_flagged}</div>}
                  </div>
                ))}
              </div>
            )}
          </>
        )}
      </Card>
    </motion.div>
  );
}
