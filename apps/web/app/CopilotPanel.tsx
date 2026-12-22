'use client';
import { startTransition, useEffect, useId, useMemo, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { apiFetch, getAccess } from './lib/auth';
import { HELP_GUIDES } from './lib/helpGuides';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';
import { AttestField, SessionChip } from './components/Gate';
import { Badge, Code, Empty, glassGlow } from './components/ui';
import { BrandMark } from './components/BrandLogo';
import BlenderUiElement from './components/BlenderUiElement';
import ProcessBanner from './components/ProcessBanner';
import CveVerifyPanel from './components/CveVerifyPanel';
import ManualCommandPanel from './components/ManualCommandPanel';
import MultiPageWorkspace from './components/MultiPageWorkspace';
import { sfxComplete, sfxDeny, sfxSelect } from './audio/sfx';
import { triggerHaptic } from './lib/xrControls';

type PlaybookId =
  | 'vulnerability-bug-zeroday-scan'
  | 'zero-day-deep-hunt'
  | 'full-device-sweep'
  | 'boot-and-fuzz-twin'
  | 'audit-endpoints'
  | 'triage-and-verify';

type AutoStep = { id: string; title: string; status: 'done' | 'skipped' | 'warn'; detail: string; href?: string };
type HelpSection = {
  section: string;
  path: string;
  howToUse: string;
  inputs?: string;
  outputs?: string;
  nextAction?: string;
};
type DeviceItem = { id: string; name: string; transport: string };
type FirmwareItem = { id: string; version: string; bytes: number; deviceId?: string | null };

export type IssueCategory = 'vulnerability' | 'bug' | 'zero-day-risk';

export type DiscoveredIssue = {
  id?: string;
  classification?: IssueCategory;
  category?: IssueCategory;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  cwe?: string;
  title: string;
  evidence: string;
  exploitationMechanics?: string;
  remediation: string;
};

export type CopilotCveCheck = {
  cveId: string;
  cwe?: string;
  existsOnInternet?: boolean | null;
  verificationSource?: string;
  source?: string;
  publishedScore?: number | null;
  inferredCvssScore?: number;
  cvss?: number;
  statusLabel?: string;
};

export type CopilotSelfScanSummary = {
  scanId?: string;
  score: number;
  status: 'secure' | 'warnings' | 'vulnerable';
  checksRun?: number;
  checksPassed?: number;
  openFindingsCount?: number;
  processSummary?: string;
};

export type VulnerabilityScanResult = {
  playbook: PlaybookId;
  completedAt: string;
  steps: AutoStep[];
  citations: { server: string; tool: string }[];
  discoveredIssues?: DiscoveredIssue[];
  cveChecks?: CopilotCveCheck[];
  selfScanSummary?: CopilotSelfScanSummary | null;
  summary: string;
};

type Msg = {
  role: 'you' | 'copilot';
  text: string;
  cites?: { server: string; tool: string }[];
  options?: { label: string; message: string }[];
  suggestedPlaybook?: PlaybookId;
  helpSections?: HelpSection[];
  steps?: AutoStep[];
  sessionId?: string;
};

const WELCOME_MSG: Msg = {
  role: 'copilot',
  text: 'Autonomous Security Copilot online. Run the Automated Vulnerability, Bug & Zero-Day Risk Scan below, browse all 13 interactive workspace guides, ask how to use any module efficiently, or verify CVEs online.',
};

const PLAYBOOKS: { id: Exclude<PlaybookId, 'vulnerability-bug-zeroday-scan'>; title: string; desc: string; requiresAttest: boolean }[] = [
  {
    id: 'zero-day-deep-hunt',
    title: 'Zero-Day Deep Hunt',
    desc: 'Pipeline + Twin fuzz + Symbolic/Taint + BLE/MQTT state fuzz + Online CVE check & Report log',
    requiresAttest: true,
  },
  {
    id: 'full-device-sweep',
    title: 'Full Device Sweep',
    desc: 'Pipeline SBOM scan + Twin boot + MCP fuzz + Endpoint audit + SIEM',
    requiresAttest: true,
  },
  {
    id: 'boot-and-fuzz-twin',
    title: 'Boot & Fuzz Twin',
    desc: 'Provision Digital Twin + snapshot + 500-exec MCP fuzzing',
    requiresAttest: true,
  },
  {
    id: 'audit-endpoints',
    title: 'Audit All Endpoints',
    desc: 'Probe every registered IoT device transport, ports & TLS posture',
    requiresAttest: true,
  },
  {
    id: 'triage-and-verify',
    title: 'Triage & SIEM Check',
    desc: 'Rank findings, inspect call-graph taint & verify SIEM/Watchdog',
    requiresAttest: false,
  },
];

const QUICK_PROMPTS = [
  'how do I use each section',
  'help with firmware intake',
  'help with load balancer and self scanner',
  'automate zero-day deep hunt',
  'verify CVE-2020-11896 online',
  'check SIEM alerts & chain health',
];

const ISSUE_BADGE: Record<IssueCategory, { label: string; tone: 'rose' | 'amber' | 'violet' }> = {
  vulnerability: { label: 'VULNERABILITY', tone: 'rose' },
  bug: { label: 'BUG', tone: 'amber' },
  'zero-day-risk': { label: 'ZERO-DAY RISK', tone: 'violet' },
};

function getIssueCategory(issue: DiscoveredIssue): IssueCategory {
  const raw = issue.classification ?? issue.category;
  if (raw === 'vulnerability' || raw === 'bug' || raw === 'zero-day-risk') return raw;
  return 'vulnerability';
}

const SEV_TONE: Record<DiscoveredIssue['severity'], 'rose' | 'amber' | 'cyan' | 'gray'> = {
  critical: 'rose',
  high: 'amber',
  medium: 'cyan',
  low: 'gray',
  info: 'gray',
};

const SAMPLE_PROBE = `char buf[64];
strcpy(buf, user_query);
system(cmd_buf);
if (access("/tmp/fw.bin", F_OK) == 0) { fopen("/tmp/fw.bin", "w"); }
srand(time(NULL));`;

export default function CopilotPanel() {
  const reduced = useSafeReducedMotion();
  const guideFilterId = useId();
  const scanProbeId = useId();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [probeText, setProbeText] = useState('');

  // Dedicated Automated Vulnerability, Bug & Zero-Day Risk Scan state
  const [scanFirmwareInput, setScanFirmwareInput] = useState('');
  const [scanDeviceId, setScanDeviceId] = useState('');
  const [scanFirmwareId, setScanFirmwareId] = useState('');
  const [includeSelfScan, setIncludeSelfScan] = useState(true);
  const [scanBusy, setScanBusy] = useState(false);
  const [scanErr, setScanErr] = useState('');
  const [scanResult, setScanResult] = useState<VulnerabilityScanResult | null>(null);
  const [issueFilter, setIssueFilter] = useState<'all' | IssueCategory>('all');

  // 13-Section Interactive Help Guide filter (uses startTransition)
  const [showGuide, setShowGuide] = useState(true);
  const [guideQueryInput, setGuideQueryInput] = useState('');
  const [guideQuery, setGuideQuery] = useState('');

  const [input, setInput] = useState('');
  const [msgs, setMsgs] = useState<Msg[]>([WELCOME_MSG]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const aliveRef = useRef(true);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    void getAccess().then(async (t) => {
      if (!aliveRef.current) return;
      setSignedIn(!!t);
      if (!t) return;
      try {
        const [dr, fr] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
        if (!aliveRef.current) return;
        const dList = dr.ok ? (((await dr.json()) as { devices?: DeviceItem[] }).devices ?? []) : [];
        const fList = fr.ok ? (((await fr.json()) as { firmware?: FirmwareItem[] }).firmware ?? []) : [];
        setDevices(dList);
        setFirmwares(fList);
        const pickedDev = dList[0]?.id ?? '';
        setDeviceId(pickedDev);
        setFirmwareId(fList.find((f) => f.deviceId === pickedDev)?.id ?? fList[0]?.id ?? '');
      } catch {
        /* empty org still uses triage & interactive guide */
      }
    });
  }, []);

  const filteredGuides = useMemo(() => {
    const q = guideQuery.trim().toLowerCase();
    if (!q) return HELP_GUIDES;
    return HELP_GUIDES.filter(
      (g) =>
        g.title.toLowerCase().includes(q) ||
        g.path.toLowerCase().includes(q) ||
        g.badge.toLowerCase().includes(q) ||
        g.purpose.toLowerCase().includes(q) ||
        g.efficientWorkflow.some((s) => s.toLowerCase().includes(q)),
    );
  }, [guideQuery]);

  const runVulnerabilityBugZeroDayScan = async () => {
    if (scanBusy) return;
    setScanBusy(true);
    setScanErr('');
    sfxSelect();
    triggerHaptic('select');

    try {
      const attId = att.trim() || localStorage.getItem('sf_att') || '';
      const trimmedInput = scanFirmwareInput.trim();
      const r = await apiFetch('/v1/copilot/automate', {
        method: 'POST',
        headers: scanDeviceId && attId ? { 'x-attestation-id': attId } : {},
        body: JSON.stringify({
          playbook: 'vulnerability-bug-zeroday-scan',
          ...(trimmedInput ? { firmwareInput: trimmedInput, probeText: trimmedInput } : {}),
          ...(scanDeviceId ? { deviceId: scanDeviceId } : {}),
          ...(scanFirmwareId ? { firmwareId: scanFirmwareId } : {}),
          ...(scanDeviceId && attId ? { attestationId: attId } : {}),
          includeSelfScan,
        }),
      });
      const j = (await r.json().catch(() => ({}))) as VulnerabilityScanResult & { error?: string };
      if (!aliveRef.current) return;
      if (r.status === 401) {
        setSignedIn(false);
        setScanErr('Sign in at /login before executing automated Copilot scans.');
        return;
      }
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      setScanResult(j);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      triggerHaptic('alert');
      setScanErr((e as Error).message);
    } finally {
      if (aliveRef.current) setScanBusy(false);
    }
  };

  const runAutomation = async (playbook: PlaybookId) => {
    if (busy) return;
    if (playbook === 'vulnerability-bug-zeroday-scan') {
      await runVulnerabilityBugZeroDayScan();
      return;
    }
    setBusy(true);
    setErr('');
    sfxSelect();
    triggerHaptic('select');
    const label = PLAYBOOKS.find((p) => p.id === playbook)?.title ?? playbook;
    setMsgs((m) => [...m.slice(-59), { role: 'you', text: `Execute automation playbook: ${label}` }]);

    try {
      const attId = att.trim() || localStorage.getItem('sf_att') || '';
      const r = await apiFetch('/v1/copilot/automate', {
        method: 'POST',
        headers: attId ? { 'x-attestation-id': attId } : {},
        body: JSON.stringify({
          playbook,
          ...(deviceId ? { deviceId } : {}),
          ...(firmwareId ? { firmwareId } : {}),
          ...(probeText.trim() ? { probeText: probeText.trim() } : {}),
          ...(attId ? { attestationId: attId } : {}),
        }),
      });
      const j = (await r.json().catch(() => ({}))) as {
        error?: string;
        summary?: string;
        steps?: AutoStep[];
        citations?: { server: string; tool: string }[];
        sessionId?: string;
      };
      if (!aliveRef.current) return;
      if (r.status === 401) {
        setSignedIn(false);
        setMsgs((m) => [...m.slice(-59), { role: 'copilot', text: 'Sign in at /login before executing automation playbooks.' }]);
        return;
      }
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (j.sessionId) localStorage.setItem('sf_last_session', j.sessionId);
      setMsgs((m) => [
        ...m.slice(-59),
        {
          role: 'copilot',
          text: j.summary ?? `${label} completed.`,
          cites: j.citations,
          steps: j.steps,
          sessionId: j.sessionId,
        },
      ]);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const sendText = async (q: string) => {
    if (!q.trim() || busy) return;
    setBusy(true);
    setErr('');
    setInput('');
    sfxSelect();
    triggerHaptic('tap');
    setMsgs((m) => [...m.slice(-59), { role: 'you', text: q }]);
    try {
      const r = await apiFetch('/v1/copilot/chat', { method: 'POST', body: JSON.stringify({ message: q }) });
      const j = await r.json().catch(() => ({}));
      if (!aliveRef.current) return;
      if (r.status === 401) {
        setSignedIn(false);
        setMsgs((m) => [...m.slice(-59), { role: 'copilot', text: 'That needs a signed-in session — sign in at /login, then ask again.' }]);
        return;
      }
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setSignedIn(true);
      const jj = j as {
        reply: string;
        citations?: { server: string; tool: string }[];
        clarify?: { label: string; message: string }[];
        suggestedPlaybook?: PlaybookId;
        helpSections?: HelpSection[];
      };
      setMsgs((m) => [
        ...m.slice(-59),
        {
          role: 'copilot',
          text: jj.reply,
          cites: jj.citations,
          options: jj.clarify,
          suggestedPlaybook: jj.suggestedPlaybook,
          helpSections: jj.helpSections,
        },
      ]);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      setErr((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const exportMarkdown = () => {
    const md = msgs
      .map((m) => {
        const citeLine = m.cites?.length ? `\n> MCP Citations: ${m.cites.map((c) => `${c.server}/${c.tool}`).join(', ')}` : '';
        const stepLines = m.steps?.length ? '\n' + m.steps.map((s) => `- **[${s.status.toUpperCase()}] ${s.title}:** ${s.detail}`).join('\n') : '';
        return `### ${m.role === 'you' ? 'Operator' : 'SentinelForge Copilot'}\n${m.text}${stepLines}${citeLine}`;
      })
      .join('\n\n');
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinelforge-copilot-automation.md';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const discoveredIssues = scanResult?.discoveredIssues ?? [];
  const filteredIssues = useMemo(
    () => (issueFilter === 'all' ? discoveredIssues : discoveredIssues.filter((i) => getIssueCategory(i) === issueFilter)),
    [discoveredIssues, issueFilter],
  );

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 18, maxWidth: 1100 }}>
      <ProcessBanner
        moduleTag="COPILOT · MCP + ZERO-DAY ORCHESTRATOR"
        title="Guided 13-Section Help & Automated Vulnerability, Bug & Zero-Day Risk Engine"
        summary="Provides interactive workflow guides for all 13 SentinelForge routes, executes end-to-end automated vulnerability, bug, and zero-day risk scans, checks CVEs online, and triggers attested twin/fuzz playbooks."
        engines={['ZeroDay Heuristics', 'Taint + Symbolic', 'NVD/CIRCL Online', '24/7 Self-Scan']}
        inputsLabel="Firmware/code snippets, optional deviceId/firmwareId, or natural-language queries"
        outputsLabel="Categorized vulnerabilities, bugs, zero-day risks, CVE checks & section guides"
        steps={[
          { label: 'Section Help', detail: 'Browse or filter all 13 workspace guides to navigate inputs, workflows, and next steps.' },
          { label: 'Automated Scan', detail: 'Run vulnerability-bug-zeroday-scan on pasted firmware/code or uploaded binaries without requiring attestation.' },
          { label: 'Corroborate & Check', detail: 'Correlate CWE/CVE signals online via NVD/MITRE/CIRCL and include 24/7 self-scan posture.' },
          { label: 'Deep Twin Playbooks', detail: 'Launch attested QEMU digital twin, BLE/MQTT fuzzing, and endpoint sweeps.' },
        ]}
      />

      <MultiPageWorkspace
        label="Copilot workspace pages"
        pages={[
          {
            id: 'scan',
            label: 'Automated Scan',
            badge: discoveredIssues.length || undefined,
            summary: 'One-click automated vulnerability, bug, and zero-day heuristic scanner with NVD/CIRCL CVE check.',
            render: () => (
              <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 18, padding: 18 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
                  <BlenderUiElement id="neural-core" size={46} />
                  <Badge tone="rose">AUTOMATED SCANNER</Badge>
                  <h2 style={{ margin: 0, fontSize: 15, color: '#f8fafc' }}>Automated Vulnerability, Bug &amp; Zero-Day Risk Scan</h2>
                  <SessionChip signedIn={signedIn} cta="Sign in to run scan" />
                </div>
                <p style={{ margin: '0 0 12px', fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.55 }}>
                  Paste source/firmware strings or select an uploaded firmware image to execute static sink detection, secret carving, crypto/kernel audit, symbolic taint tracing, zero-day heuristic scoring, online CVE verification, and 24/7 platform self-audit in one automated sweep.
                </p>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10, alignItems: 'center' }}>
                  <select
                    className="sf-input"
                    aria-label="Scan firmware image"
                    value={scanFirmwareId}
                    onChange={(e) => setScanFirmwareId(e.target.value)}
                    style={{ flex: '1 1 200px', fontSize: 12.5 }}
                  >
                    <option value="">Use pasted firmware/code probe below</option>
                    {firmwares.map((f) => (
                      <option key={f.id} value={f.id}>
                        v{f.version} ({Math.max(1, Math.round(f.bytes / 1024))}KB)
                      </option>
                    ))}
                  </select>
                  <select
                    className="sf-input"
                    aria-label="Optional attested device for scan"
                    value={scanDeviceId}
                    onChange={(e) => setScanDeviceId(e.target.value)}
                    style={{ flex: '1 1 210px', fontSize: 12.5 }}
                  >
                    <option value="">No hardware device binding (no attestation needed)</option>
                    {devices.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name} ({d.transport.toUpperCase()})
                      </option>
                    ))}
                  </select>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6, fontSize: 12, color: '#cbd5e1', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={includeSelfScan}
                      onChange={(e) => setIncludeSelfScan(e.target.checked)}
                      style={{ accentColor: '#22d3ee', width: 15, height: 15 }}
                    />
                    Include 24/7 Platform Self-Scan
                  </label>
                </div>

                <label htmlFor={scanProbeId} style={{ display: 'block', fontSize: 11.5, color: '#94a3b8', marginBottom: 5 }}>
                  Firmware / Code / Config Probe Input (optional if firmware image selected):
                </label>
                <textarea
                  id={scanProbeId}
                  className="sf-input"
                  rows={3}
                  placeholder="Paste C/firmware strings, CGI paths, shell sinks, or leave blank to run against selected firmware/default diagnostics…"
                  value={scanFirmwareInput}
                  onChange={(e) => setScanFirmwareInput(e.target.value)}
                  style={{ width: '100%', fontFamily: 'monospace', fontSize: 12, resize: 'vertical', marginBottom: 10 }}
                />

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                  <button
                    type="button"
                    className="sf-btn sf-btn-accent"
                    disabled={scanBusy || signedIn !== true}
                    onClick={() => void runVulnerabilityBugZeroDayScan()}
                  >
                    {scanBusy ? 'Running Automated Scan…' : '⚡ Run Vulnerability, Bug & Zero-Day Scan'}
                  </button>
                  <button type="button" className="sf-btn" onClick={() => setScanFirmwareInput(SAMPLE_PROBE)}>
                    Load Sample Vulnerable Snippet
                  </button>
                  {scanResult && (
                    <button
                      type="button"
                      className="sf-btn"
                      onClick={() => {
                        const blob = new Blob([JSON.stringify(scanResult, null, 2)], { type: 'application/json' });
                        const url = URL.createObjectURL(blob);
                        const a = document.createElement('a');
                        a.href = url;
                        a.download = 'copilot-vulnerability-zeroday-scan.json';
                        a.click();
                        window.setTimeout(() => URL.revokeObjectURL(url), 1000);
                      }}
                    >
                      Export Scan JSON
                    </button>
                  )}
                </div>

                {scanErr && (
                  <p role="alert" style={{ color: '#f87171', fontSize: 12.5, margin: '10px 0 0' }}>
                    {scanErr}
                  </p>
                )}

                {scanResult && (
                  <div role="status" aria-live="polite" style={{ marginTop: 14, display: 'flex', flexDirection: 'column', gap: 10 }}>
                    <div className="sf-hw-card" style={{ padding: '10px 12px', display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                      <Badge tone="green">SCAN COMPLETE</Badge>
                      <span style={{ fontSize: 12.5, color: '#f8fafc', flex: 1 }}>{scanResult.summary}</span>
                      {scanResult.selfScanSummary && (
                        <Badge tone={scanResult.selfScanSummary.status === 'secure' ? 'green' : scanResult.selfScanSummary.status === 'warnings' ? 'amber' : 'rose'}>
                          Self-Scan {scanResult.selfScanSummary.score}/100 ({scanResult.selfScanSummary.status.toUpperCase()})
                        </Badge>
                      )}
                    </div>

                    {discoveredIssues.length > 0 ? (
                      <>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                          <span style={{ fontSize: 11.5, color: '#94a3b8' }}>Filter issues ({discoveredIssues.length}):</span>
                          {(['all', 'vulnerability', 'bug', 'zero-day-risk'] as const).map((cat) => (
                            <button
                              key={cat}
                              type="button"
                              className={issueFilter === cat ? 'sf-btn sf-btn-accent' : 'sf-btn'}
                              aria-pressed={issueFilter === cat}
                              style={{ padding: '4px 10px', fontSize: 11, minHeight: 28 }}
                              onClick={() => setIssueFilter(cat)}
                            >
                              {cat === 'all'
                                ? `All (${discoveredIssues.length})`
                                : `${ISSUE_BADGE[cat].label} (${discoveredIssues.filter((i) => getIssueCategory(i) === cat).length})`}
                            </button>
                          ))}
                        </div>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(280px, 1fr))', gap: 10 }}>
                          {filteredIssues.map((issue, idx) => {
                            const cat = getIssueCategory(issue);
                            const badge = ISSUE_BADGE[cat] ?? ISSUE_BADGE.vulnerability;
                            const sevTone = SEV_TONE[issue.severity] ?? 'gray';
                            return (
                              <div key={issue.id ?? `${issue.title}-${idx}`} className="sf-hw-card" style={{ padding: '10px 12px' }}>
                                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', marginBottom: 4 }}>
                                  <Badge tone={badge.tone}>{badge.label}</Badge>
                                  <Badge tone={sevTone}>{String(issue.severity ?? 'info').toUpperCase()}</Badge>
                                  {issue.cwe && <Badge tone="cyan">{issue.cwe}</Badge>}
                                </div>
                                <strong style={{ color: '#f8fafc', fontSize: 12.5 }}>{issue.title}</strong>
                                <div style={{ fontSize: 11.5, color: '#cbd5e1', marginTop: 4 }}>
                                  <strong>Evidence:</strong> {issue.evidence}
                                </div>
                                {issue.exploitationMechanics && (
                                  <div style={{ fontSize: 11.5, color: '#fda4af', marginTop: 3 }}>
                                    <strong>Exploitation:</strong> {issue.exploitationMechanics}
                                  </div>
                                )}
                                <div style={{ fontSize: 11.5, color: '#6ee7b7', marginTop: 3 }}>
                                  <strong>Remediation:</strong> {issue.remediation}
                                </div>
                              </div>
                            );
                          })}
                        </div>
                      </>
                    ) : (
                      <Empty title="No vulnerabilities, bugs, or zero-day risks detected" hint="Try loading the sample vulnerable snippet or selecting a firmware binary." />
                    )}

                    {scanResult.cveChecks && scanResult.cveChecks.length > 0 && (
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
                        <span style={{ fontSize: 11.5, color: '#94a3b8' }}>CVE Checks:</span>
                        {scanResult.cveChecks.map((c) => {
                          const score = c.publishedScore ?? c.inferredCvssScore ?? c.cvss;
                          const src = c.verificationSource ?? c.source ?? 'checked';
                          return (
                            <Badge key={c.cveId} tone={c.existsOnInternet === true ? 'green' : c.existsOnInternet === false ? 'rose' : 'amber'}>
                              {c.cveId} {score != null ? `· CVSS ${score}` : ''} ({src})
                            </Badge>
                          );
                        })}
                      </div>
                    )}
                  </div>
                )}
              </motion.section>
            ),
          },
          {
            id: 'playbooks',
            label: 'Autonomous Playbooks',
            badge: PLAYBOOKS.length,
            summary: 'Attested QEMU twin, BLE/MQTT fuzzing, zero-day taint hunting, and fleet automation workflows.',
            render: () => (
              <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 18, padding: 18 }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
                  <BrandMark size={24} />
                  <h2 style={{ margin: 0, color: '#22d3ee', fontSize: 12.5, letterSpacing: 1.8 }}>AUTONOMOUS TWIN &amp; FLEET PLAYBOOKS</h2>
                  <SessionChip signedIn={signedIn} cta="Sign in to automate" />
                  <AttestField att={att} onChange={setAtt} />
                </div>

                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12, alignItems: 'center' }}>
                  <select
                    className="sf-input"
                    aria-label="Copilot target device"
                    value={deviceId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setDeviceId(id);
                      const linked = firmwares.find((f) => f.deviceId === id)?.id;
                      if (linked) setFirmwareId(linked);
                    }}
                    style={{ flex: '1 1 200px', fontSize: 12.5 }}
                  >
                    <option value="">{devices.length ? 'Select device target…' : 'Org default scope'}</option>
                    {devices.map((d) => (
                      <option key={d.id} value={d.id}>
                        {d.name} ({d.transport.toUpperCase()})
                      </option>
                    ))}
                  </select>
                  <select
                    className="sf-input"
                    aria-label="Copilot firmware image"
                    value={firmwareId}
                    onChange={(e) => setFirmwareId(e.target.value)}
                    style={{ flex: '1 1 200px', fontSize: 12.5 }}
                  >
                    <option value="">No firmware attached</option>
                    {firmwares.map((f) => (
                      <option key={f.id} value={f.id}>
                        v{f.version} ({Math.max(1, Math.round(f.bytes / 1024))}KB)
                      </option>
                    ))}
                  </select>
                  <input
                    className="sf-input"
                    aria-label="Optional bug or taint symbols"
                    placeholder="Optional bug/taint symbols (e.g. recv -> strcpy; uart_read -> system)"
                    value={probeText}
                    onChange={(e) => setProbeText(e.target.value)}
                    style={{ flex: '2 1 280px', fontSize: 12.5 }}
                  />
                </div>

                <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10 }}>
                  {PLAYBOOKS.map((pb) => (
                    <button
                      key={pb.id}
                      type="button"
                      disabled={busy || signedIn !== true}
                      onClick={() => void runAutomation(pb.id)}
                      className="sf-glass sf-card-hover"
                      onPointerMove={glassGlow}
                      style={{
                        textAlign: 'left',
                        borderRadius: 12,
                        padding: '12px 14px',
                        cursor: busy || signedIn !== true ? 'not-allowed' : 'pointer',
                        color: 'inherit',
                        display: 'flex',
                        flexDirection: 'column',
                        gap: 4,
                      }}
                    >
                      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                        <strong style={{ fontSize: 13, color: '#f1f5f9' }}>{pb.title}</strong>
                        <Badge tone={pb.requiresAttest ? 'violet' : 'cyan'}>{pb.requiresAttest ? 'ATTESTED' : 'LIVE'}</Badge>
                      </div>
                      <span style={{ fontSize: 11.5, color: '#94a3b8', lineHeight: 1.45 }}>{pb.desc}</span>
                    </button>
                  ))}
                </div>
              </motion.section>
            ),
          },
          {
            id: 'console',
            label: 'MCP Agent Console',
            badge: msgs.length,
            summary: 'Interactive natural-language security operator console with step execution traces and Markdown export.',
            render: () => (
              <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 20, padding: 22 }}>
                <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10, marginBottom: 14, flexWrap: 'wrap' }}>
                  <h2 style={{ margin: 0, fontSize: 12, letterSpacing: 2, color: '#7dd3fc', fontFamily: 'monospace' }}>MCP AGENT CONSOLE</h2>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <button type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={exportMarkdown} disabled={msgs.length <= 1}>
                      Export .md
                    </button>
                    <button type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => setMsgs([WELCOME_MSG])} disabled={msgs.length <= 1}>
                      Clear
                    </button>
                  </div>
                </div>

                <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minHeight: 220, maxHeight: 480, overflowY: 'auto', marginBottom: 14, paddingRight: 4 }}>
                  {msgs.map((m, i) => (
                    <motion.div
                      key={i}
                      initial={reduced ? false : { opacity: 0, y: 8 }}
                      animate={{ opacity: 1, y: 0 }}
                      transition={{ duration: 0.25 }}
                      style={{
                        alignSelf: m.role === 'you' ? 'flex-end' : 'flex-start',
                        background: m.role === 'you' ? 'linear-gradient(100deg, rgba(8,145,178,0.35), rgba(124,58,237,0.35))' : 'rgba(15,23,42,0.75)',
                        border: m.role === 'you' ? '1px solid rgba(34,211,238,0.32)' : '1px solid rgba(255,255,255,0.09)',
                        borderRadius: 14,
                        padding: '12px 15px',
                        maxWidth: '92%',
                        whiteSpace: 'pre-wrap',
                        fontSize: 13.5,
                        lineHeight: 1.6,
                      }}
                    >
                      {m.role === 'copilot' && (
                        <div style={{ fontSize: 10.5, letterSpacing: 2, color: '#22d3ee', marginBottom: 6 }}>COPILOT · MCP + ZERO-DAY AGENT</div>
                      )}
                      {m.text}

                      {m.steps && m.steps.length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 10 }}>
                          {m.steps.map((s) => (
                            <div key={s.id} style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(2,6,23,0.65)', border: '1px solid rgba(255,255,255,0.07)', fontSize: 12.5 }}>
                              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                                <Badge tone={s.status === 'done' ? 'green' : s.status === 'warn' ? 'amber' : 'gray'}>{s.status.toUpperCase()}</Badge>
                                <strong style={{ color: '#e2e8f0' }}>{s.title}</strong>
                                {s.href && (
                                  <a href={s.href} style={{ color: '#22d3ee', fontSize: 11.5, marginLeft: 'auto' }}>
                                    open →
                                  </a>
                                )}
                              </div>
                              <div style={{ color: '#94a3b8', marginTop: 4 }}>{s.detail}</div>
                            </div>
                          ))}
                        </div>
                      )}

                      {m.helpSections && m.helpSections.length > 0 && (
                        <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 10 }}>
                          {m.helpSections.map((hs) => (
                            <div key={hs.path} className="sf-hw-card" style={{ padding: '9px 11px', fontSize: 12 }}>
                              <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 4 }}>
                                <strong style={{ color: '#f8fafc' }}>{hs.section}</strong>
                                <a href={hs.path} style={{ color: '#22d3ee', fontSize: 11.5, marginLeft: 'auto' }}>
                                  Open {hs.path} →
                                </a>
                              </div>
                              <div style={{ color: '#cbd5e1', lineHeight: 1.45 }}>{hs.howToUse}</div>
                              {hs.inputs && (
                                <div style={{ color: '#94a3b8', fontSize: 11.5, marginTop: 4 }}>
                                  <strong style={{ color: '#67e8f9' }}>Inputs:</strong> {hs.inputs}
                                </div>
                              )}
                              {hs.outputs && (
                                <div style={{ color: '#94a3b8', fontSize: 11.5, marginTop: 2 }}>
                                  <strong style={{ color: '#d8b4fe' }}>Outputs:</strong> {hs.outputs}
                                </div>
                              )}
                              {hs.nextAction && (
                                <div style={{ color: '#6ee7b7', fontSize: 11.5, marginTop: 2 }}>
                                  <strong>Next:</strong> {hs.nextAction}
                                </div>
                              )}
                            </div>
                          ))}
                        </div>
                      )}

                      {m.suggestedPlaybook && (
                        <div style={{ marginTop: 10 }}>
                          <button
                            type="button"
                            className="sf-btn sf-btn-accent"
                            style={{ fontSize: 12, padding: '6px 12px' }}
                            disabled={busy || scanBusy}
                            onClick={() => void runAutomation(m.suggestedPlaybook!)}
                          >
                            Execute {m.suggestedPlaybook} now →
                          </button>
                        </div>
                      )}

                      {m.cites && m.cites.length > 0 && (
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                          {m.cites.map((c, ci) => (
                            <Badge key={`${c.server}-${c.tool}-${ci}`} tone="cyan">
                              {c.server}/{c.tool}
                            </Badge>
                          ))}
                        </div>
                      )}

                      {m.options && m.options.length > 0 && (
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                          {m.options.map((o) => (
                            <button key={o.label} type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => void sendText(o.message)} disabled={busy}>
                              {o.label}
                            </button>
                          ))}
                        </div>
                      )}
                    </motion.div>
                  ))}
                  {busy && (
                    <div role="status" style={{ color: '#94a3b8', fontSize: 13, display: 'flex', gap: 6, alignItems: 'center' }}>
                      <span className="sf-typing">
                        <span />
                        <span />
                        <span />
                      </span>{' '}
                      executing workflow &amp; MCP tools…
                    </div>
                  )}
                </div>

                {err && (
                  <p role="alert" style={{ color: '#f87171', fontSize: 13 }}>
                    {err}
                  </p>
                )}

                <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
                  {QUICK_PROMPTS.map((s) => (
                    <button key={s} type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => void sendText(s)} disabled={busy || signedIn !== true}>
                      {s}
                    </button>
                  ))}
                </div>

                <div style={{ display: 'flex', gap: 8 }}>
                  <input
                    className="sf-input"
                    aria-label="Ask Copilot"
                    placeholder={signedIn === true ? 'Ask how to use any section, verify a CVE online, or trigger automation…' : 'Sign in to run automation & queries'}
                    value={input}
                    onChange={(e) => setInput(e.target.value)}
                    onKeyDown={(e) => e.key === 'Enter' && void sendText(input)}
                    style={{ flex: 1 }}
                  />
                  <button
                    type="button"
                    className="sf-btn sf-btn-accent"
                    onClick={() => void sendText(input)}
                    disabled={busy || signedIn !== true}
                    title={signedIn === false ? 'Sign in to chat & automate' : undefined}
                  >
                    Run
                  </button>
                </div>
              </motion.section>
            ),
          },
          {
            id: 'guides',
            label: '13 Guides, CVE & CLI',
            badge: HELP_GUIDES.length,
            summary: 'Interactive 13-section platform reference, live NVD/CIRCL CVE checker, and manual CLI playbooks.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 18, padding: 16 }}>
                  <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, flexWrap: 'wrap', marginBottom: showGuide ? 12 : 0 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                      <Badge tone="cyan">13-SECTION HELP CENTER</Badge>
                      <h2 style={{ margin: 0, color: '#e2e8f0', fontSize: 14 }}>How to Use Every SentinelForge Workspace Efficiently</h2>
                    </div>
                    <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                      {showGuide && (
                        <>
                          <label htmlFor={guideFilterId} style={{ position: 'absolute', width: 1, height: 1, overflow: 'hidden', clip: 'rect(0 0 0 0)' }}>
                            Filter workspace guides
                          </label>
                          <input
                            id={guideFilterId}
                            type="search"
                            className="sf-input"
                            placeholder="Filter 13 guides (e.g. load balancer, intake, reports)…"
                            value={guideQueryInput}
                            onChange={(e) => {
                              const v = e.target.value;
                              setGuideQueryInput(v);
                              startTransition(() => setGuideQuery(v));
                            }}
                            style={{ width: 250, fontSize: 12 }}
                          />
                        </>
                      )}
                      <button
                        type="button"
                        className="sf-btn"
                        aria-expanded={showGuide}
                        style={{ padding: '5px 11px', fontSize: 11.5 }}
                        onClick={() => setShowGuide((v) => !v)}
                      >
                        {showGuide ? 'Hide Guides −' : 'Show All 13 Guides +'}
                      </button>
                    </div>
                  </div>
                  {showGuide && (
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(235px, 1fr))', gap: 10 }}>
                      {filteredGuides.map((card) => (
                        <div key={card.path} className="sf-hw-card" style={{ padding: '10px 12px', display: 'flex', flexDirection: 'column', gap: 6 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 6, justifyContent: 'space-between' }}>
                            <a href={card.path} style={{ color: '#f8fafc', fontWeight: 700, fontSize: 12.5, textDecoration: 'none' }}>
                              {card.title} →
                            </a>
                            <Badge tone="violet">{card.badge}</Badge>
                          </div>
                          <Code>{card.path}</Code>
                          <p style={{ margin: 0, fontSize: 11.5, color: '#cbd5e1', lineHeight: 1.45 }}>{card.purpose}</p>
                          <ol style={{ margin: 0, paddingLeft: 16, fontSize: 11, color: '#94a3b8', lineHeight: 1.45 }}>
                            {card.efficientWorkflow.map((step) => (
                              <li key={step}>{step}</li>
                            ))}
                          </ol>
                          <div style={{ fontSize: 10.5, color: '#67e8f9', marginTop: 'auto' }}>{card.outputsAndNextStep}</div>
                        </div>
                      ))}
                    </div>
                  )}
                </motion.section>

                <CveVerifyPanel defaultCve="CVE-2020-11896" title="COPILOT LIVE INTERNET CVE & ZERO-DAY CHECK" />
                <ManualCommandPanel compact moduleKey="copilot" />
              </div>
            ),
          },
        ]}
      />
    </div>
  );
}
