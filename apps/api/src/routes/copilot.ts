import { Router } from 'express';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { callLocal, listLocalTools } from '@sentinelforge/mcp-servers';
import {
  analyzeEntropy,
  analyzeZeroDayHeuristics,
  auditDeviceEndpoint,
  auditFirmwareCrypto,
  auditKernelAndServices,
  BLE_GATT,
  buggyGattTarget,
  buildTwin,
  extractStrings,
  feedInput,
  fuzzProtocol,
  inferCallGraphFromStrings,
  inspectElfHardening,
  launchTwin,
  parseElf,
  priorityOf,
  runPipeline,
  scanSecrets,
  scanSinks,
  takeSnapshot,
  traceTaint,
  verifySymbolicConstraints,
} from '@sentinelforge/workers';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import { narrate, verifyCveBatch, verifyCveOnline } from '../intel.js';
import { correlateCveSignals, explainZeroDayVector, recordDeviceTestEvent } from '../services/deviceAssurance.js';
import { runSelfScan } from '../services/selfScanner.js';
import { audit, getSiemEventsAsync, verifyAuditChainAsync } from '../db.js';
import {
  findAttestation,
  getFirmware,
  listDevices,
  listFindings,
  listFirmware,
  nextAnalysisRunSeq,
  persistAnalysisRun,
  putRun,
  putSession,
} from '../store.js';
import { runWatchdogCheck } from '../services/watchdog.js';

const router = Router();

const DEMO_GRAPH = ['recv -> parse_query', 'parse_query -> strcpy', 'recv -> handle_cmd', 'handle_cmd -> system'].join('\n');

// Demo fixtures (canned graph, canned CVE rows) are only allowed outside
// production unless an operator explicitly opts in. Production Copilot output
// must be grounded in the caller's real firmware/probe input.
const demoDataEnabled = () => process.env.NODE_ENV !== 'production' || process.env.ALLOW_DEMO_ROUTES === '1';

type Citation = { server: string; tool: string };
type PlaybookId =
  | 'full-device-sweep'
  | 'zero-day-deep-hunt'
  | 'boot-and-fuzz-twin'
  | 'audit-endpoints'
  | 'triage-and-verify'
  | 'vulnerability-bug-zeroday-scan';

type SectionGuide = {
  section: string;
  path: string;
  howToUse: string;
  inputs: string;
  outputs: string;
  nextAction: string;
};

type Answer = {
  reply: string;
  citations: Citation[];
  clarify?: { label: string; message: string }[];
  suggestedPlaybook?: PlaybookId;
  helpSections?: SectionGuide[];
};

const SECTION_GUIDES: SectionGuide[] = [
  {
    section: 'Forge Overview (/)',
    path: '/',
    howToUse: 'Review the SentinelForge architecture, live pipeline telemetry overview, and launch directly into Firmware Intake, Device Lab, or Copilot.',
    inputs: 'No mandatory inputs — browse platform pipeline stages or sign in for org-scoped operations.',
    outputs: 'Interactive platform tour, live posture preview, and quick-launch links across all 13 modules.',
    nextAction: 'Sign in at /account or upload your first firmware artifact at /intake.',
  },
  {
    section: 'Operations Dashboard (/dashboard)',
    path: '/dashboard',
    howToUse: 'Monitor org-wide fleet consensus, confirmed findings, priority distribution, and recent analysis runs in real time.',
    inputs: 'Authenticated org session; optional severity/confidence filters.',
    outputs: 'Consensus KPIs, priority-ranked findings queue, and quick links to /telemetry self-scan and /reports.',
    nextAction: 'Click any top-priority finding to inspect corroboration evidence or open /copilot to triage.',
  },
  {
    section: 'Firmware Intake (/intake)',
    path: '/intake',
    howToUse: 'Upload .bin/.img/.elf images to run container unpacking, static sinks, secret carving, SBOM CycloneDX extraction, ELF hardening, and zero-day heuristics.',
    inputs: 'Firmware binary upload (.bin/.img/.elf/.hex), version tag, and optional target device binding.',
    outputs: 'SHA-256 ingestion receipt, per-stage pipeline progress, SBOM components, ELF hardening matrix, and consensus findings.',
    nextAction: 'Inspect findings in /dashboard, correlate CVEs in /radar, or boot the image in /emulator.',
  },
  {
    section: 'Telemetry, Load Balancer & Self-Scanner (/telemetry)',
    path: '/telemetry',
    howToUse: 'Track live SIEM tamper-evident hash chains, 24/7 Watchdog latency, the application-level Load Balancer (strategy & node health), and the 24/7 Security Self-Scanner.',
    inputs: 'Load balancer strategy selection (least-connections / round-robin / weighted-response-time), node toggles, and manual self-scan triggers.',
    outputs: 'Real-time SSE SIEM alerts, p50/p95/p99 latency metrics, per-node LB health, and Self-Scanner security score (0-100) with remediation guidance.',
    nextAction: 'Trigger Run Self-Scan Now or switch LB strategy, then export posture evidence in /reports.',
  },
  {
    section: 'Connected Devices (/devices)',
    path: '/devices',
    howToUse: 'Discover or register USB, Wi-Fi, BLE, Zigbee, Z-Wave, UART, and JTAG targets, mint signed owner attestations, and launch fleet sweeps.',
    inputs: 'Device name, transport type, hardware fingerprint, and authorization attestation scope/legal basis.',
    outputs: 'Org-scoped device inventory, valid x-attestation-id tokens, and batch fleet attack-surface summaries.',
    nextAction: 'Attest a device to unlock hardware-gated scans in /lab, /emulator, /audit, and /attacks.',
  },
  {
    section: 'Device Lab & Zero-Day Hunter (/lab)',
    path: '/lab',
    howToUse: 'Run multi-engine Zero-Day Hunter analysis combining binary matrix, taint chains, symbolic constraints, protocol state fuzzing, and runtime probe symbols.',
    inputs: 'Attested deviceId, optional firmwareId, focus category, openPorts, tlsVersion, and probeText snippets.',
    outputs: 'Kill-chain stages, taint paths, binary hardening matrix, correlated CVE references (SBOM-matched N-days and class precedents), and ranked zero-day candidates.',
    nextAction: 'Verify candidate CVEs on /radar or replay discovered faults in /emulator and /attacks.',
  },
  {
    section: 'QEMU Digital Twin Emulator (/emulator)',
    path: '/emulator',
    howToUse: 'Provision ARM/MIPS/RISC-V digital twins backed by firmware images, feed custom fuzz/console payloads, capture deterministic snapshots, and inspect crashes.',
    inputs: 'Architecture/memory config, optional firmwareId, console/fuzz payloads, and snapshot labels.',
    outputs: 'Twin session ID, deterministic state-hash snapshots, crash records, and reproducible replay traces.',
    nextAction: 'Run chained scenarios against the twin in /attacks or inspect recorded events in /reports.',
  },
  {
    section: 'Safe Terminal Attack Simulator (/attacks)',
    path: '/attacks',
    howToUse: 'Execute safe, self-contained simulated attack scenarios in the visual terminal against internal fixtures (no external traffic) or attested digital twins.',
    inputs: 'Scenario selection (24 built-in IoT, memory, kernel, boot/EMFI & zero-day scenarios), execution mode (Sandboxed Fixture vs. Attested Twin), and playback speed.',
    outputs: 'Streaming terminal telemetry, triggered CWE/CVE precedents, verdict, and structured remediation steps synced to /reports.',
    nextAction: 'Open /reports to review the generated Simulated Attack Findings & Remediations table and export.',
  },
  {
    section: 'Endpoint & Network Audit (/audit)',
    path: '/audit',
    howToUse: 'Audit IoT device endpoints (open ports, TLS version, secure boot) and analyze network flow samples for cleartext/beaconing/Modbus anomalies.',
    inputs: 'Attested deviceId, openPorts[], tlsVersion, secureBootEnabled flag, and JSON network flow samples.',
    outputs: 'Endpoint hardening posture score, failed check details, network anomaly alerts, and correlated CVEs.',
    nextAction: 'Remediate exposed debug/cleartext ports and review the audit trail in /reports.',
  },
  {
    section: 'N-Day CVE Radar (/radar)',
    path: '/radar',
    howToUse: 'Poll NVD 2.0 advisories, match against firmware SBOMs, verify CVE/CVSS IDs live against NVD/MITRE/CIRCL, and verify binary patches.',
    inputs: 'CVE-YYYY-NNNN identifier, optional CWE/CVSS vector/description, or firmware SBOM & patch binary pair.',
    outputs: 'Live verification status (verified-online / not-found-online / offline-fallback), inferred CVSS, conceptual exploitation steps, and remediation steps.',
    nextAction: 'Use verified CVE verdicts and conceptual zero-day guidance inside /reports CycloneDX VEX exports.',
  },
  {
    section: 'Security Reports & VEX (/reports)',
    path: '/reports',
    howToUse: 'Review simulated attack findings & remediations (available even before sign-in), full org assurance dossiers, confirmed CVEs, and platform self-audit posture.',
    inputs: 'Optional deviceId filter and export format selection (Markdown, JSON, CycloneDX VEX 1.5, Enterprise Audit, Print/PDF).',
    outputs: 'Executive KPI strip, attack simulation findings with remediations, verified CVE list, and platformSelfScan/loadBalancer summary.',
    nextAction: 'Export signed Markdown/JSON/VEX deliverables or print a PDF report for compliance review.',
  },
  {
    section: 'Autonomous Security Copilot (/copilot)',
    path: '/copilot',
    howToUse: 'Ask natural-language questions across all 13 workspaces, inspect live MCP engine telemetry, or execute the Automated Vulnerability, Bug & Zero-Day Scan playbook.',
    inputs: 'Chat prompt or automation playbook inputs (firmwareInput, probeText, optional firmwareId/deviceId, includeSelfScan).',
    outputs: 'Targeted workflow help, MCP-cited answers, categorized discoveredIssues (vulnerability/bug/zero-day-risk), cveChecks, and selfScanSummary.',
    nextAction: 'Run vulnerability-bug-zeroday-scan on suspicious code/strings and export or triage the discovered issues.',
  },
  {
    section: 'Account, MFA & Team RBAC (/account)',
    path: '/account',
    howToUse: 'Sign up or log in with TOTP 2FA/OAuth, manage active sessions and recovery codes, rotate passwords, and invite or manage Owner/Admin/Analyst/Viewer/Auditor teammates.',
    inputs: 'Credentials, 6-digit TOTP or recovery code, session revocation IDs, or teammate invite email/role.',
    outputs: 'Authenticated JWT session, rotating refresh cookies, recovery codes, and org RBAC roster updates.',
    nextAction: 'Verify your role has scan:run (Analyst+) before executing automated scans in /copilot or /devices.',
  },
];

const SECTION_MATCHERS: { path: string; patterns: { re: RegExp; weight: number }[] }[] = [
  {
    path: '/',
    patterns: [
      { re: /\bforge overview\b/i, weight: 4 },
      { re: /\bhome page\b|\blanding page\b/i, weight: 3 },
      { re: /\boverview\b/i, weight: 1 },
      { re: /(?:^|\s)\/(?:\s|$)/, weight: 3 },
    ],
  },
  {
    path: '/dashboard',
    patterns: [
      { re: /\/dashboard\b/i, weight: 4 },
      { re: /\boperations dashboard\b/i, weight: 4 },
      { re: /\bdashboard\b/i, weight: 3 },
      { re: /\bconsensus\b/i, weight: 1 },
    ],
  },
  {
    path: '/intake',
    patterns: [
      { re: /\/intake\b/i, weight: 4 },
      { re: /\bfirmware intake\b/i, weight: 4 },
      { re: /\bintake\b/i, weight: 3 },
      { re: /\bupload firmware\b/i, weight: 3 },
      { re: /\bbinary intel/i, weight: 2 },
    ],
  },
  {
    path: '/telemetry',
    patterns: [
      { re: /\/telemetry\b/i, weight: 4 },
      { re: /\bload[- ]?balancer\b/i, weight: 4 },
      { re: /\bself[- ]?scan(?:ner)?\b/i, weight: 4 },
      { re: /\b24\/?7\b/i, weight: 2 },
      { re: /\btelemetry\b/i, weight: 3 },
      { re: /\bsiem\b|\bwatchdog\b/i, weight: 2 },
    ],
  },
  {
    path: '/devices',
    patterns: [
      { re: /\/devices\b/i, weight: 4 },
      { re: /\bconnected devices\b/i, weight: 4 },
      { re: /\bdevices?\b/i, weight: 2 },
      { re: /\battest(?:ation)?\b/i, weight: 2 },
      { re: /\bsweep fleet\b/i, weight: 2 },
    ],
  },
  {
    path: '/lab',
    patterns: [
      { re: /\/lab\b/i, weight: 4 },
      { re: /\bdevice lab\b/i, weight: 4 },
      { re: /\bzero[- ]?day hunter\b/i, weight: 4 },
      { re: /\blab\b/i, weight: 3 },
    ],
  },
  {
    path: '/emulator',
    patterns: [
      { re: /\/emulator\b/i, weight: 4 },
      { re: /\bdigital twin\b/i, weight: 4 },
      { re: /\bqemu\b/i, weight: 3 },
      { re: /\bemulator\b/i, weight: 3 },
    ],
  },
  {
    path: '/attacks',
    patterns: [
      { re: /\/attacks\b/i, weight: 4 },
      { re: /\battack sim(?:ulator|ulation)?\b/i, weight: 4 },
      { re: /\bterminal attack\b/i, weight: 4 },
      { re: /\battack scenarios?\b/i, weight: 3 },
      { re: /\battacks?\b/i, weight: 2 },
    ],
  },
  {
    path: '/audit',
    patterns: [
      { re: /\/audit\b/i, weight: 4 },
      { re: /\bendpoint(?: & network)? audit\b/i, weight: 4 },
      { re: /\bnetwork audit\b/i, weight: 4 },
      { re: /\bpentest\b/i, weight: 3 },
      { re: /\baudit\b/i, weight: 2 },
    ],
  },
  {
    path: '/radar',
    patterns: [
      { re: /\/radar\b/i, weight: 4 },
      { re: /\bcve radar\b/i, weight: 4 },
      { re: /\bn[- ]?day\b/i, weight: 3 },
      { re: /\bradar\b/i, weight: 3 },
      { re: /\bpatch verif/i, weight: 2 },
    ],
  },
  {
    path: '/reports',
    patterns: [
      { re: /\/reports\b/i, weight: 4 },
      { re: /\bsecurity reports?\b/i, weight: 4 },
      { re: /\breports?\b/i, weight: 3 },
      { re: /\bdossier\b/i, weight: 3 },
      { re: /\bvex\b|\bcyclonedx\b/i, weight: 2 },
    ],
  },
  {
    path: '/copilot',
    patterns: [
      { re: /\/copilot\b/i, weight: 4 },
      { re: /\bcopilot\b/i, weight: 3 },
      { re: /\bplaybooks?\b/i, weight: 2 },
    ],
  },
  {
    path: '/account',
    patterns: [
      { re: /\/account\b/i, weight: 4 },
      { re: /\baccount\b/i, weight: 3 },
      { re: /\bmfa\b|\btotp\b|\brbac\b/i, weight: 3 },
      { re: /\brecovery codes?\b|\bteam\b/i, weight: 2 },
    ],
  },
];

const SECTION_HELP_CUE_RE = /\b(?:how\s+(?:do\s+i|to)\s+use|help(?:\s+me)?(?:\s+with)?|guide|tutorial|explain|walkthrough|workflow|inputs?|outputs?|what\s+(?:is|does))\b/i;
const EXPLICIT_ROUTE_RE = /(?:^|\s)\/(?:dashboard|intake|telemetry|devices|lab|emulator|attacks|audit|radar|reports|copilot|account)?(?:\s|$|[?.!,])/i;
const ALL_SECTIONS_RE = /\b(?:all|each|every)\s+sections?\b/i;

function matchSectionGuide(message: string): SectionGuide | null {
  if (ALL_SECTIONS_RE.test(message)) return null;
  const scored = SECTION_MATCHERS.map((entry) => ({
    path: entry.path,
    score: entry.patterns.reduce((sum, p) => sum + (p.re.test(message) ? p.weight : 0), 0),
  })).sort((a, b) => b.score - a.score);
  const [best] = scored;
  if (!best || best.score === 0) return null;
  return SECTION_GUIDES.find((g) => g.path === best.path) ?? null;
}

function formatSectionHelpAnswer(guide: SectionGuide): Answer {
  const suggestedPlaybook: PlaybookId | undefined =
    guide.path === '/copilot' || guide.path === '/lab' || guide.path === '/intake'
      ? 'vulnerability-bug-zeroday-scan'
      : guide.path === '/audit'
        ? 'audit-endpoints'
        : guide.path === '/emulator'
          ? 'boot-and-fuzz-twin'
          : undefined;
  return {
    reply: `${guide.section}\nWorkflow: ${guide.howToUse}\nInputs: ${guide.inputs}\nOutputs: ${guide.outputs}\nNext Action: ${guide.nextAction}`,
    citations: [],
    helpSections: [guide],
    ...(suggestedPlaybook ? { suggestedPlaybook } : {}),
  };
}

async function speak(intent: string, reply: string, citations: Citation[], extra: Partial<Answer> = {}): Promise<Answer> {
  const n = await narrate(intent, reply);
  return { ...(n ? { reply: n } : { reply }), citations, ...extra };
}

async function tool(server: Parameters<typeof callLocal>[0], toolName: string, args: Record<string, unknown> = {}) {
  try {
    const r = await callLocal(server, toolName, args);
    return { ok: true as const, output: r.output };
  } catch (e) {
    return { ok: false as const, error: (e as Error).message };
  }
}

type IntentId =
  | 'guide'
  | 'section_help'
  | 'automate'
  | 'epss'
  | 'fuzz'
  | 'taint'
  | 'graph'
  | 'attacksim'
  | 'radar'
  | 'patch'
  | 'rot'
  | 'pipeline'
  | 'fleet'
  | 'siem';
const INTENTS: { id: IntentId; label: string; example: string; patterns: RegExp[] }[] = [
  {
    id: 'guide',
    label: 'Section Help Guide',
    example: 'how do I use each section',
    patterns: [/\bhow to use\b/i, /\bguide\b/i, /\btutorial\b/i, /\bsections?\b/i, /\bworkflow\b/i],
  },
  {
    id: 'automate',
    label: 'Automate workflow',
    example: 'automate vulnerability bug zeroday scan',
    patterns: [/\bautomat\w*\b/i, /\borchestrat\w*\b/i, /\bsweep\b/i, /\bzero[- ]?day\b/i, /run all/i, /end-?to-?end/i, /\bbug\s+scan\b/i],
  },
  { id: 'epss', label: 'CVE & EPSS check', example: 'verify CVE-2024-3094 online', patterns: [/cve-\d{4}-\d{4,}/i, /\bepss\b/i] },
  { id: 'fuzz', label: 'Fuzz campaign', example: 'run a fuzz campaign', patterns: [/\bfuzz\w*\b/i, /\bcampaign\b/i, /\bcrash\b/i] },
  { id: 'taint', label: 'Taint analysis', example: 'trace taint to sinks', patterns: [/\btaint\b/i, /symbolic/i, /call.?graph/i, /\bsinks?\b/i] },
  { id: 'graph', label: 'Attack paths', example: 'show attack paths', patterns: [/\bgraph\b/i, /attack.?paths?/i, /attack.?chains?/i, /\bexploit\b/i] },
  { id: 'attacksim', label: 'Attack scenario', example: 'run the Mirai scenario', patterns: [/attack.?sim/i, /scenario/i, /mirai/i, /adversary/i, /emulat/i] },
  { id: 'radar', label: 'N-day radar', example: 'check the N-day radar', patterns: [/radar/i, /n-?day/i, /disclosure/i] },
  { id: 'patch', label: 'Patch check', example: 'how do I verify a patch', patterns: [/\bpatch\b/i, /\bfix\b/i, /verif/i] },
  { id: 'rot', label: 'Secure boot', example: 'secure boot checklist', patterns: [/\brot\b/i, /secure.?boot/i, /\bpsa\b/i, /rollback/i, /\bjtag\b/i, /secure element/i] },
  { id: 'pipeline', label: 'Scanning help', example: 'how do I scan firmware', patterns: [/\bsbom\b/i, /pipeline/i, /\bstages?\b/i, /firmware/i, /\bscan\b/i, /\busb\b/i, /device/i] },
  { id: 'fleet', label: 'Fleet posture', example: 'summarize my fleet posture', patterns: [/\bfleet\b/i, /\bposture\b/i, /\bsummary\b/i, /\bfindings?\b/i, /intel/i] },
  { id: 'siem', label: 'SIEM & watchdog', example: 'check SIEM alerts and watchdog', patterns: [/\bsiem\b/i, /\bwatchdog\b/i, /\banomal/i, /\baudit\b/i, /\bhealth\b/i] },
];

function route(message: string): { intent: IntentId; sectionGuide?: SectionGuide } | { clarify: { label: string; message: string }[] } | { none: true } {
  if (SECTION_HELP_CUE_RE.test(message) || EXPLICIT_ROUTE_RE.test(message)) {
    const matched = matchSectionGuide(message);
    if (matched) return { intent: 'section_help', sectionGuide: matched };
  }

  const scored = INTENTS.filter((i) => i.id !== 'section_help')
    .map((intent) => ({
      intent,
      score: intent.patterns.reduce((n, re) => n + (re.test(message) ? 1 : 0), 0),
    }))
    .sort((a, b) => b.score - a.score);
  const [best, second] = scored;
  if (best.score === 0) {
    const fallbackSection = matchSectionGuide(message);
    if (fallbackSection) return { intent: 'section_help', sectionGuide: fallbackSection };
    return { none: true };
  }
  if (best.score > (second?.score ?? 0)) return { intent: best.intent.id };
  const options = scored
    .filter((s) => s.score > 0)
    .slice(0, 3)
    .map((s) => ({ label: s.intent.label, message: s.intent.example }));
  return { clarify: options.length ? options : INTENTS.slice(0, 3).map((s) => ({ label: s.label, message: s.example })) };
}

async function answer(message: string, orgId: string): Promise<Answer> {
  const m = message.toLowerCase();
  if (/^(?:help|what can you|capabilit)/i.test(m) || (/\bhow\b/.test(m) && /\buse\b/.test(m) && /\b(?:each|all|every)?\s*sections?\b/.test(m))) {
    const targeted = matchSectionGuide(message);
    if (targeted) {
      return formatSectionHelpAnswer(targeted);
    }
    const tools = listLocalTools()
      .map((s) => `• ${s.server}: ${s.tools.join(', ')}`)
      .join('\n');
    return {
      reply: `I answer from live MCP engines, verify CVEs on the internet, guide you through every workspace, and run full multi-step Zero-Day automation playbooks.\n\nSection Efficiency Guide (${SECTION_GUIDES.length} routes):\n${SECTION_GUIDES.map((g) => `• ${g.section}: ${g.howToUse}`).join('\n')}\n\nTry:\n${INTENTS.filter((i) => i.id !== 'section_help').map((i) => `• "${i.example}"`).join('\n')}\n\nServers:\n${tools}`,
      citations: [],
      helpSections: SECTION_GUIDES,
      suggestedPlaybook: 'vulnerability-bug-zeroday-scan',
    };
  }

  const r = route(message);
  if ('clarify' in r) {
    return {
      reply: 'That matches multiple capabilities — select one to execute:',
      citations: [],
      clarify: r.clarify,
    };
  }
  if ('none' in r) {
    return {
      reply: `I am grounded in live tool output and automation playbooks. Try "help" or one of:\n${INTENTS.filter((i) => i.id !== 'section_help').map((i) => `• "${i.example}"`).join('\n')}`,
      citations: [],
    };
  }

  switch (r.intent) {
    case 'section_help':
      return formatSectionHelpAnswer(r.sectionGuide ?? SECTION_GUIDES[0]);
    case 'guide':
      return {
        reply: `Here is the recommended expert workflow across all ${SECTION_GUIDES.length} SentinelForge workspaces:\n${SECTION_GUIDES.map((g, idx) => `${idx + 1}. ${g.section} — ${g.howToUse}`).join('\n')}`,
        citations: [],
        helpSections: SECTION_GUIDES,
        suggestedPlaybook: 'vulnerability-bug-zeroday-scan',
      };
    case 'automate': {
      const pb: PlaybookId = /vulnerability|bug|zeroday|zero-day scan/i.test(message)
        ? 'vulnerability-bug-zeroday-scan'
        : /zero[- ]?day|deep/i.test(message)
          ? 'zero-day-deep-hunt'
          : /\bfuzz|twin\b/i.test(message)
            ? 'boot-and-fuzz-twin'
            : /\bendpoint|port|pentest\b/i.test(message)
              ? 'audit-endpoints'
              : /\btriage|siem|verify\b/i.test(message)
                ? 'triage-and-verify'
                : 'full-device-sweep';
      return {
        reply: `Autonomous playbook "${pb}" is ready to inspect binary hardening, trace taint chains, run zero-day heuristics & self-scans, verify CVEs on NVD/MITRE/CIRCL, and log reports. Trigger it directly from the Playbook Engine.`,
        citations: [
          { server: 'fuzz-orchestrator-mcp', tool: 'campaign_run' },
          ...(demoDataEnabled() ? [{ server: 'graph-query-mcp', tool: 'demo_graph' }] : []),
        ],
        suggestedPlaybook: pb,
      };
    }
    case 'epss': {
      const cve = /cve-\d{4}-\d{4,}/i.exec(message)?.[0].toUpperCase() ?? '';
      const t = await tool('cve-epss-mcp', 'epss_lookup', { cve });
      if (!t.ok && !cve) return { reply: `Specify a valid CVE-YYYY-NNNN ID to verify EPSS and live NVD/CIRCL existence.`, citations: [] };
      const o = t.ok ? (t.output as { epss: number | null; source: string; note?: string }) : { epss: null, source: 'nvd-live' };
      const online = cve ? await verifyCveOnline(cve).catch(() => null) : null;
      const guide = cve
        ? explainZeroDayVector({
            cveId: cve,
            cwe: online?.cwe ?? undefined,
            vector: message,
            existsOnInternet: online?.existsOnInternet ?? null,
            officialSummary: online?.officialSummary ?? null,
            cvss: online?.publishedScore ?? null,
            source: online?.source ?? null,
            sourcesChecked: online?.sourcesChecked,
          })
        : null;
      const lines = [
        `${cve}: EPSS ${o.epss !== null ? o.epss : 'N/A'} (${o.source}).`,
        online
          ? `Internet Check (${online.source}): ${
              online.existsOnInternet === true
                ? `EXISTS ONLINE — CVSS ${online.publishedScore ?? 'N/A'} ${online.publishedVector ? `(${online.publishedVector})` : ''}`
                : online.existsOnInternet === false
                  ? 'NOT FOUND on NVD/MITRE/CIRCL — Novel Zero-Day Candidate'
                  : 'Network unavailable (offline fallback)'
            }.`
          : 'Live NVD/CIRCL check available in /reports & /radar.',
        ...(guide ? [`Exploitation Mechanics: ${guide.exploitationMechanics}`, `Remediation: ${guide.remediation}`] : []),
      ];
      return speak(
        'epss-lookup',
        lines.join('\n'),
        [{ server: 'cve-epss-mcp', tool: 'epss_lookup' }]
      );
    }
    case 'fuzz': {
      const t = await tool('fuzz-orchestrator-mcp', 'campaign_run', { seeds: ['GET /', 'GET /admin'], iterations: 500 });
      if (!t.ok) return { reply: `Fuzz campaign failed to start: ${t.error}.`, citations: [] };
      const o = t.output as { execs: number; coverage: number[]; crashCount: number; guidance: string; crashes: { reason: string }[] };
      const top = o.crashes.slice(0, 3).map((c, i) => `${i + 1}. ${c.reason}`).join('\n');
      return speak(
        'fuzz-campaign',
        `500-exec campaign (${o.guidance}): ${o.execs} execs, blocks [${o.coverage.join(', ')}], ${o.crashCount} crash(es).${top ? `\nTop crashes:\n${top}` : ''}`,
        [{ server: 'fuzz-orchestrator-mcp', tool: 'campaign_run' }]
      );
    }
    case 'taint': {
      if (!demoDataEnabled()) {
        return {
          reply: 'Taint tracing needs real target input. Upload firmware in /intake or run a Copilot playbook with a firmwareId/probeText; demo graphs are disabled in production.',
          citations: [],
        };
      }
      const t = await tool('symbolic-exec-mcp', 'trace_taint', { graphText: DEMO_GRAPH });
      if (!t.ok) return { reply: `Taint analysis failed: ${t.error}.`, citations: [] };
      const paths = t.output as { source: string; sink: string; path: string[]; sanitized: boolean }[];
      const lines = paths.map((p, i) => `${i + 1}. ${p.source} → ${p.sink} via ${p.path.join(' → ')}${p.sanitized ? ' (sanitized — lower priority)' : ''}`).join('\n');
      return speak('taint-analysis', `${paths.length} source→sink chain(s):\n${lines}`, [{ server: 'symbolic-exec-mcp', tool: 'trace_taint' }]);
    }
    case 'graph': {
      if (!demoDataEnabled()) {
        return {
          reply: 'No attack graph is attached to this chat prompt. Build one from real taint evidence via /v1/graph/build or upload firmware in /intake and run a hunt playbook.',
          citations: [],
        };
      }
      const t = await tool('graph-query-mcp', 'demo_graph', {});
      if (!t.ok) return { reply: `Attack-graph query failed: ${t.error}.`, citations: [] };
      const o = t.output as { paths: { nodes: string[]; risk: number; hops: number }[] };
      const lines = o.paths.map((p, i) => `${i + 1}. risk ${p.risk} (${p.hops} hops): ${p.nodes.join(' → ')}`).join('\n');
      return speak('attack-paths', `Ranked chains, attacker-cheapest first:\n${lines}`, [{ server: 'graph-query-mcp', tool: 'demo_graph' }]);
    }
    case 'attacksim':
      return { reply: 'Open /attacks to execute adversary emulation against a live twin with deterministic snapshots and repro bundles.', citations: [] };
    case 'radar':
      return { reply: 'Open /radar to correlate live NVD 2.0 advisories against your firmware SBOMs with act-now / triage / clear verdicts.', citations: [] };
    case 'patch':
      return { reply: 'Open /radar or /intake to verify binary patches, ELF hardening, and signature/anti-rollback authenticity.', citations: [] };
    case 'rot':
      return {
        reply: 'Root-of-Trust checklist: immutable ROM RoT, anti-rollback monotonic fuses, disabled JTAG/UART debug backdoors, and hardware-backed keys (SE/TPM/TrustZone).',
        citations: [],
      };
    case 'pipeline':
      return {
        reply: 'Pipeline stages: acquisition → unpack → static+secrets → SBOM/VEX → RoT → discovery (taint+fuzz) → binary intelligence → consensus. Upload on /intake or launch an autonomous sweep here.',
        citations: [],
      };
    case 'fleet': {
      const [devices, firmware, findings] = await Promise.all([listDevices(orgId), listFirmware(orgId), listFindings(orgId, { limit: 100 })]);
      const confirmed = findings.filter((f) => f.confidence === 'Confirmed').length;
      const top = findings.slice(0, 3).map((f) => `• [${f.confidence}] ${f.title}`).join('\n');
      return speak(
        'fleet-posture',
        `Live org telemetry: ${devices.length} registered device(s), ${firmware.length} firmware image(s), ${findings.length} finding(s) (${confirmed} Confirmed).${top ? `\nTop queue:\n${top}` : ''}`,
        []
      );
    }
    case 'siem': {
      const [events, chain, wd] = await Promise.all([getSiemEventsAsync(orgId, 20), verifyAuditChainAsync(), runWatchdogCheck({ notify: false })]);
      const high = events.filter((e) => e.severity === 'critical' || e.severity === 'high');
      return speak(
        'siem-watchdog',
        `SIEM hash chain: ${chain.intact ? 'INTACT' : 'BROKEN'} (${chain.checked} entries), ${high.length} high/critical event(s) in latest ${events.length}. Watchdog: ${wd.healthy ? 'HEALTHY' : 'INCIDENT'} (p95 ${wd.metrics.p95LatencyMs}ms, loop p99 ${wd.metrics.eventLoopLagP99Ms}ms).`,
        []
      );
    }
  }
}

router.post('/chat', requireAuth, async (req, res) => {
  const p = z.object({ message: z.string().min(1).max(2000) }).safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: 'message required' });
  const org = (req as unknown as { user?: { org?: string } }).user?.org ?? '';
  try {
    res.json(await answer(p.data.message, org));
  } catch (e) {
    res.status(500).json({ error: 'copilot failed: ' + (e as Error).message });
  }
});

const automateSchema = z.object({
  playbook: z.enum([
    'full-device-sweep',
    'zero-day-deep-hunt',
    'boot-and-fuzz-twin',
    'audit-endpoints',
    'triage-and-verify',
    'vulnerability-bug-zeroday-scan',
  ]),
  deviceId: z.string().min(1).max(64).optional(),
  firmwareId: z.string().min(1).max(64).optional(),
  firmwareInput: z.string().max(65536).optional(),
  probeText: z.string().max(32768).optional(),
  includeSelfScan: z.boolean().default(true),
  openPorts: z.array(z.number().int().min(1).max(65535)).max(64).optional(),
  tlsVersion: z.string().max(32).optional(),
  secureBootEnabled: z.boolean().optional(),
  attestationId: z.string().min(1).max(128).optional(),
});

type AutoStep = { id: string; title: string; status: 'done' | 'skipped' | 'warn'; detail: string; href?: string };

type DiscoveredIssue = {
  id: string;
  classification: 'vulnerability' | 'bug' | 'zero-day-risk';
  severity: 'critical' | 'high' | 'medium' | 'low';
  cwe: string;
  title: string;
  evidence: string;
  exploitationMechanics: string;
  remediation: string;
};

function sinkCwe(sink: string): string {
  if (sink === 'system' || sink === 'popen' || sink === 'execve') return 'CWE-78';
  if (sink === 'sprintf' || sink === 'vsprintf') return 'CWE-134';
  if (sink === 'strtok') return 'CWE-676';
  return 'CWE-120';
}

// POST /v1/copilot/automate — multi-step autonomous workflow orchestrator
router.post('/automate', requireAuth, async (req, res) => {
  const p = automateSchema.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message ?? 'invalid playbook request' });
  const user = (req as unknown as { user: { sub: string; org: string; role: 'Owner' | 'Admin' | 'Analyst' | 'Viewer' | 'Auditor' } }).user;
  const orgId = user.org;
  const playbook = p.data.playbook;
  const attId = (req.headers['x-attestation-id'] as string | undefined)?.trim() || p.data.attestationId?.trim() || '';

  if (playbook !== 'triage-and-verify') {
    if (user.role === 'Viewer' || user.role === 'Auditor') {
      return res.status(403).json({ error: 'Forbidden: scan:run permission required for automated execution' });
    }
    const requiresAttestation = playbook !== 'vulnerability-bug-zeroday-scan' || Boolean(p.data.deviceId);
    if (requiresAttestation) {
      if (!attId) {
        return res.status(403).json({ error: 'Attestation required — register/attest a device at /devices or enter attestation ID first.' });
      }
      const attRow = await findAttestation(attId, orgId);
      if (!attRow) {
        return res.status(403).json({ error: 'Attestation ID is not valid for your organization.' });
      }
    }
  }

  const steps: AutoStep[] = [];
  const citations: Citation[] = [];
  let sessionId: string | undefined;
  let pipelineRunId: string | undefined;

  try {
    const [devices, firmwares, findings] = await Promise.all([
      listDevices(orgId),
      listFirmware(orgId),
      listFindings(orgId, { limit: 100 }),
    ]);

    if (p.data.deviceId && !devices.some((d) => d.id === p.data.deviceId)) {
      return res.status(404).json({ error: 'device not found in your org' });
    }
    if (p.data.firmwareId && !firmwares.some((f) => f.id === p.data.firmwareId)) {
      return res.status(404).json({ error: 'firmware not found in your org' });
    }

    const targetDevice =
      playbook === 'vulnerability-bug-zeroday-scan'
        ? p.data.deviceId
          ? devices.find((d) => d.id === p.data.deviceId)
          : undefined
        : p.data.deviceId
          ? devices.find((d) => d.id === p.data.deviceId)
          : devices[0];

    const targetFw =
      playbook === 'vulnerability-bug-zeroday-scan'
        ? p.data.firmwareId
          ? firmwares.find((f) => f.id === p.data.firmwareId)
          : !p.data.firmwareInput && !p.data.probeText
            ? firmwares[0]
            : undefined
        : p.data.firmwareId
          ? firmwares.find((f) => f.id === p.data.firmwareId)
          : firmwares[0];
    const fwLoaded = targetFw ? await getFirmware(targetFw.id, orgId) : null;

    if (playbook === 'vulnerability-bug-zeroday-scan') {
      const textChunks: string[] = [];
      if (fwLoaded) {
        textChunks.push(extractStrings(fwLoaded.data));
        textChunks.push(Buffer.from(fwLoaded.data.slice(0, 131_072)).toString('latin1'));
      }
      if (p.data.firmwareInput?.trim()) textChunks.push(p.data.firmwareInput.trim());
      if (p.data.probeText?.trim()) textChunks.push(p.data.probeText.trim());
      const rawText = textChunks.join('\n').trim() || (demoDataEnabled() ? DEMO_GRAPH : '');

      const zdReport = analyzeZeroDayHeuristics({ text: rawText, binary: fwLoaded?.data });
      const sinks = scanSinks(rawText);
      const secrets = scanSecrets(rawText);
      const cryptoReport = auditFirmwareCrypto(rawText);
      const kernelReport = auditKernelAndServices(rawText);
      const taintPaths = traceTaint(inferCallGraphFromStrings(rawText));
      const symReport = verifySymbolicConstraints(rawText, taintPaths);

      const signalText = [
        rawText,
        ...zdReport.factors.map((f) => `${f.cwe} ${f.title} ${f.evidence}`),
        ...sinks.map((s) => s.sink),
        ...cryptoReport.findings.map((c) => `${c.id} ${c.title}`),
        ...kernelReport.findings.map((k) => `${k.id} ${k.title}`),
      ].join('\n');

      const rawCves = correlateCveSignals({
        sbomText: rawText,
        signalsText: signalText,
      });
      const liveCveMap = await verifyCveBatch(rawCves.map((c) => c.cveId));
      const cveChecks = rawCves.map((c) => {
        const live = liveCveMap.get(c.cveId);
        const guidance = explainZeroDayVector({
          cveId: c.cveId,
          cwe: live?.cwe ?? c.cwe,
          vector: live?.publishedVector ?? c.title,
          existsOnInternet: live?.existsOnInternet ?? null,
          officialSummary: live?.officialSummary ?? c.summary,
          cvss: live?.publishedScore ?? c.cvss,
          cvssVector: live?.publishedVector ?? null,
          source: live?.source ?? null,
          sourcesChecked: live?.sourcesChecked,
        });
        return {
          ...c,
          existsOnInternet: live?.existsOnInternet ?? null,
          verificationSource: live?.source ?? 'offline-fallback',
          publishedScore: live?.publishedScore ?? null,
          publishedVector: live?.publishedVector ?? null,
          ...guidance,
        };
      });

      const issues: DiscoveredIssue[] = [];
      const seenIssueKeys = new Set<string>();
      const pushIssue = (issue: DiscoveredIssue) => {
        if (issues.length >= 64) return;
        const key = `${issue.classification}:${issue.cwe}:${issue.title}`;
        if (seenIssueKeys.has(key)) return;
        seenIssueKeys.add(key);
        issues.push(issue);
      };

      // 1. Zero-Day Risks (heuristic factors + exploitable symbolic verdicts)
      for (const factor of zdReport.factors) {
        pushIssue({
          id: `iss-${factor.id}-${issues.length + 1}`,
          classification: 'zero-day-risk',
          severity: factor.severity,
          cwe: factor.cwe,
          title: factor.title,
          evidence: factor.lineNumber ? `Line ${factor.lineNumber}: ${factor.evidence}` : factor.evidence,
          exploitationMechanics: factor.exploitationConcept,
          remediation: factor.remediation,
        });
      }
      for (const v of symReport.verdicts.filter((x) => x.status === 'exploitable')) {
        const cwe = v.formatStringRisk ? 'CWE-134' : v.integerOverflowRisk ? 'CWE-190' : sinkCwe(v.sink);
        const guidance = explainZeroDayVector({ cwe, vector: `${v.sink} ${v.constraintSummary}`, existsOnInternet: null });
        pushIssue({
          id: `iss-sym-${v.sink}-${v.lineNumber}`,
          classification: 'zero-day-risk',
          severity: v.formatStringRisk || v.sink === 'gets' || v.sink === 'system' ? 'critical' : 'high',
          cwe,
          title: `Exploitable symbolic path to ${v.sink}()`,
          evidence: `Line ${v.lineNumber}: ${v.constraintSummary}`,
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: guidance.remediation,
        });
      }

      // 2. Known / Configuration / Secret / Crypto / Kernel Vulnerabilities
      for (const sec of secrets) {
        const guidance = explainZeroDayVector({ cwe: 'CWE-798', vector: `hardcoded ${sec.ruleId}`, existsOnInternet: null });
        pushIssue({
          id: `iss-sec-${sec.ruleId}-${sec.line}`,
          classification: 'vulnerability',
          severity: sec.severity,
          cwe: 'CWE-798',
          title: `Hardcoded credential or secret (${sec.ruleId})`,
          evidence: `Line ${sec.line}: ${sec.preview}`,
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: guidance.remediation,
        });
      }
      for (const cf of cryptoReport.findings) {
        const cwe = cf.category === 'tls' ? 'CWE-295' : cf.category === 'prng' ? 'CWE-338' : 'CWE-327';
        const guidance = explainZeroDayVector({ cwe, vector: cf.title, existsOnInternet: null });
        pushIssue({
          id: `iss-crypto-${cf.id}`,
          classification: 'vulnerability',
          severity: cf.severity,
          cwe,
          title: cf.title,
          evidence: cf.evidence,
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: cf.remediation,
        });
      }
      for (const kf of kernelReport.findings) {
        const cwe =
          kf.surface === 'bootloader'
            ? 'CWE-1258'
            : kf.surface === 'credentials'
              ? 'CWE-798'
              : kf.surface === 'daemon'
                ? 'CWE-319'
                : 'CWE-693';
        const guidance = explainZeroDayVector({ cwe, vector: kf.title, existsOnInternet: null });
        pushIssue({
          id: `iss-kern-${kf.id}`,
          classification: 'vulnerability',
          severity: kf.severity,
          cwe,
          title: kf.title,
          evidence: kf.evidence,
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: kf.remediation,
        });
      }
      for (const cve of rawCves.filter((x) => x.matchKind === 'sbom-direct')) {
        pushIssue({
          id: `iss-cve-${cve.cveId}`,
          classification: 'vulnerability',
          severity: cve.cvss >= 9 ? 'critical' : cve.cvss >= 7 ? 'high' : 'medium',
          cwe: cve.cwe,
          title: `${cve.cveId}: ${cve.title}`,
          evidence: cve.summary,
          exploitationMechanics: cve.exploitationMechanics,
          remediation: cve.remediation,
        });
      }

      // 3. Bugs (unsafe sink calls, unsanitized taint paths, symbolic needs-review)
      for (const s of sinks) {
        const cwe = sinkCwe(s.sink);
        const guidance = explainZeroDayVector({ cwe, vector: s.sink, existsOnInternet: null });
        pushIssue({
          id: `iss-sink-${s.sink}`,
          classification: 'bug',
          severity: ['strcpy', 'gets', 'sprintf', 'vsprintf', 'system', 'popen'].includes(s.sink) ? 'high' : 'medium',
          cwe,
          title: `Unsafe sink invocation: ${s.sink}() (${s.count} hit${s.count === 1 ? '' : 's'})`,
          evidence: `${s.sink} detected ${s.count} time(s) in analyzed firmware/code input`,
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: guidance.remediation,
        });
      }
      for (const tp of taintPaths.filter((t) => !t.sanitized)) {
        const cwe = sinkCwe(tp.sink);
        const guidance = explainZeroDayVector({ cwe, vector: `${tp.source} ${tp.sink}`, existsOnInternet: null });
        pushIssue({
          id: `iss-taint-${tp.source}-${tp.sink}`,
          classification: 'bug',
          severity: 'high',
          cwe,
          title: `Unsanitized dataflow bug: ${tp.source} -> ${tp.sink}`,
          evidence: tp.path.join(' -> '),
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: guidance.remediation,
        });
      }
      for (const v of symReport.verdicts.filter((x) => x.status === 'needs-review')) {
        const cwe = sinkCwe(v.sink);
        const guidance = explainZeroDayVector({ cwe, vector: v.sink, existsOnInternet: null });
        pushIssue({
          id: `iss-sym-bug-${v.sink}-${v.lineNumber}`,
          classification: 'bug',
          severity: 'medium',
          cwe,
          title: `Unverified bounds invariant at ${v.sink}()`,
          evidence: `Line ${v.lineNumber}: ${v.constraintSummary}`,
          exploitationMechanics: guidance.exploitationMechanics,
          remediation: guidance.remediation,
        });
      }

      const discoveredIssues = issues;

      const selfScanReport = p.data.includeSelfScan !== false ? await runSelfScan({ trigger: 'copilot' }) : null;
      const selfScanSummary = selfScanReport
        ? {
            scanId: selfScanReport.scanId,
            trigger: selfScanReport.trigger,
            status: selfScanReport.status,
            score: selfScanReport.score,
            checksRun: selfScanReport.checksRun,
            checksPassed: selfScanReport.checksPassed,
            openFindingsCount: selfScanReport.findings.filter((f) => f.status === 'open' && f.severity !== 'info').length,
            findings: selfScanReport.findings,
            processSummary: selfScanReport.processSummary,
          }
        : null;

      if (targetDevice) {
        await recordDeviceTestEvent({
          orgId,
          deviceId: targetDevice.id,
          firmwareId: fwLoaded?.record.id ?? null,
          sessionId: null,
          kind: 'zero-day-hunt',
          name: 'Copilot Vulnerability, Bug & Zero-Day Scan',
          verdict: `${issues.length} issue(s) (${zdReport.factors.length} zero-day factor(s), ${sinks.length} sink(s), ${secrets.length} secret(s))`,
          severity: issues.some((i) => i.severity === 'critical') ? 'critical' : issues.length > 0 ? 'high' : 'info',
          cvss: rawCves[0]?.publishedScore ?? rawCves[0]?.cvss ?? 0,
          steps: [
            `ZeroDayHeuristic risk=${zdReport.riskScore}/100 (${zdReport.factors.length} factors)`,
            `Static: sinks=${sinks.length}, secrets=${secrets.length}, crypto=${cryptoReport.findings.length}, kernel=${kernelReport.findings.length}`,
            `Taint=${taintPaths.length}, Symbolic exploitable=${symReport.exploitableCount}`,
            `Self-Scan: ${selfScanReport ? `${selfScanReport.status} (${selfScanReport.score}/100)` : 'skipped'}`,
          ],
          cvesConfirmed: rawCves,
          metrics: {
            playbook,
            riskScore: zdReport.riskScore,
            issueCount: issues.length,
            cvssBasis: rawCves[0]?.cvssBasis ?? 'none',
          },
        });
      }

      const useDemoGraph = demoDataEnabled();
      const [graphRes, taintRes] = await Promise.all([
        useDemoGraph
          ? tool('graph-query-mcp', 'demo_graph', {})
          : tool('graph-query-mcp', 'attack_paths', { taintPaths: taintPaths.filter((t) => !t.sanitized) }),
        tool('symbolic-exec-mcp', 'trace_taint', { graphText: rawText.slice(0, 8192) }),
      ]);
      if (graphRes.ok) citations.push({ server: 'graph-query-mcp', tool: useDemoGraph ? 'demo_graph' : 'attack_paths' });
      if (taintRes.ok) citations.push({ server: 'symbolic-exec-mcp', tool: 'trace_taint' });

      const vulnCount = issues.filter((i) => i.classification === 'vulnerability').length;
      const bugCount = issues.filter((i) => i.classification === 'bug').length;
      const zdCount = issues.filter((i) => i.classification === 'zero-day-risk').length;

      steps.push(
        {
          id: 'static-crypto-kernel',
          title: 'Static Sinks, Secrets, Crypto & Kernel Audit',
          status: secrets.length > 0 || cryptoReport.findings.length > 0 || kernelReport.findings.length > 0 || sinks.length > 0 ? 'warn' : 'done',
          detail: `Sinks=${sinks.length}, Secrets=${secrets.length}, Crypto=${cryptoReport.findings.length} (grade ${cryptoReport.grade}), Kernel=${kernelReport.findings.length} (score ${kernelReport.hardeningScore}/100).`,
          href: '/intake',
        },
        {
          id: 'zeroday-taint-symbolic',
          title: 'Zero-Day Heuristics, Taint & Symbolic Constraint Verification',
          status: zdReport.factors.length > 0 || symReport.exploitableCount > 0 ? 'warn' : 'done',
          detail: `Heuristic risk=${zdReport.riskScore}/100 (${zdReport.factors.length} zero-day factor(s)), Taint=${taintPaths.filter((t) => !t.sanitized).length} unsanitized, Symbolic exploitable=${symReport.exploitableCount}.`,
          href: '/lab',
        },
        {
          id: 'cve-correlation',
          title: 'CVE Signal Correlation & Registry Verification',
          status: cveChecks.length > 0 ? 'warn' : 'done',
          detail: `${cveChecks.length} CVE candidate(s) correlated (${rawCves.map((c) => c.cveId).join(', ') || 'none'}).`,
          href: '/radar',
        },
        {
          id: 'platform-self-scan',
          title: 'Platform 24/7 Security Self-Scan',
          status: !selfScanReport ? 'skipped' : selfScanReport.status === 'vulnerable' ? 'warn' : 'done',
          detail: selfScanReport
            ? `Status=${selfScanReport.status}, Score=${selfScanReport.score}/100 (${selfScanReport.checksPassed}/${selfScanReport.checksRun} checks passed).`
            : 'Self-scan skipped per includeSelfScan=false.',
          href: '/telemetry',
        },
      );

      await audit('copilot_automation', { orgId, userId: user.sub, targetId: targetDevice?.id ?? fwLoaded?.record.id ?? playbook, ip: req.ip });

      return res.json({
        playbook,
        completedAt: new Date().toISOString(),
        ...(sessionId ? { sessionId } : {}),
        ...(pipelineRunId ? { pipelineRunId } : {}),
        steps,
        citations,
        discoveredIssues,
        cveChecks,
        selfScanSummary,
        summary: `vulnerability-bug-zeroday-scan finished: ${issues.length} issue(s) classified (${vulnCount} vulnerability, ${bugCount} bug, ${zdCount} zero-day-risk), ${cveChecks.length} CVE check(s), self-scan ${selfScanReport ? `${selfScanReport.status} (${selfScanReport.score}/100)` : 'skipped'}.`,
      });
    }

    if (playbook === 'full-device-sweep' || playbook === 'zero-day-deep-hunt' || playbook === 'boot-and-fuzz-twin') {
      // Step 1: Firmware static + binary intel run (when firmware uploaded)
      if (playbook === 'full-device-sweep' || playbook === 'zero-day-deep-hunt') {
        if (fwLoaded) {
          const fw = fwLoaded;
          const runId = randomUUID();
          pipelineRunId = runId;
          const startedAt = new Date().toISOString();
          const seq = await nextAnalysisRunSeq();
          const state = await runPipeline(fw.data, { id: fw.record.id, version: fw.record.version });
          const write = await persistAnalysisRun(
            orgId,
            fw.record.id,
            { seq, startedAt },
            state.consensus.map((c) => ({
              title: c.title,
              confidence: c.confidence,
              engines: c.engines as string[],
              why: c.why.join('; '),
              ...(c.snapshotRef ? { snapshotRef: c.snapshotRef } : {}),
              ...(c.epss != null ? { epss: c.epss } : {}),
              ...(c.ssvc ? { ssvc: c.ssvc } : {}),
            }))
          );
          await putRun(orgId, runId, {
            runId,
            status: 'done',
            firmwareId: fw.record.id,
            version: fw.record.version,
            createdAt: startedAt,
            finishedAt: new Date().toISOString(),
            findingsCount: write.rows.length,
            stageStatus: state.stages,
            metrics: state.metrics,
          });
          steps.push({
            id: 'firmware-pipeline',
            title: 'Firmware Pipeline & SBOM Extraction',
            status: 'done',
            detail: `Analyzed ${fw.record.version} (${fw.record.bytes} B): ${write.rows.length} consensus finding(s), ${state.artifacts.sbom?.components.length ?? 0} SBOM component(s).`,
            href: '/intake',
          });
        } else {
          steps.push({
            id: 'firmware-pipeline',
            title: 'Firmware Pipeline & SBOM Extraction',
            status: 'skipped',
            detail: 'No uploaded firmware image in org yet — upload on /intake or /lab to attach binary bytes.',
            href: '/intake',
          });
        }
      }

      // Step 2: Provision & boot Digital Twin + feed seed probe + snapshot
      const twin = buildTwin({
        arch: 'arm',
        memoryMb: 256,
        ...(fwLoaded
          ? {
              image: {
                firmwareId: fwLoaded.record.id,
                version: fwLoaded.record.version,
                sha256: fwLoaded.record.sha256,
                bytes: fwLoaded.record.bytes,
                data: fwLoaded.data,
              },
            }
          : {}),
      });
      if (fwLoaded) {
        await launchTwin(twin, {
          firmwareId: fwLoaded.record.id,
          version: fwLoaded.record.version,
          sha256: fwLoaded.record.sha256,
          bytes: fwLoaded.record.bytes,
          data: fwLoaded.data,
        });
      }
      feedInput(twin, 'getprop && id && netstat -tuln');
      const snap = takeSnapshot(twin, `copilot-${playbook}`);
      await putSession(orgId, twin.id, twin);
      sessionId = twin.id;
      steps.push({
        id: 'digital-twin',
        title: 'Digital Twin Provision & Snapshot',
        status: 'done',
        detail: `Session ${twin.id} (${twin.arch}, ${twin.memoryMb}MB) provisioned with baseline snapshot ${snap.id} (${snap.stateHash.slice(0, 12)}).`,
        href: `/emulator?session=${encodeURIComponent(twin.id)}`,
      });

      // Step 3: Automated Fuzz Campaign (MCP)
      const fuzzRes = await tool('fuzz-orchestrator-mcp', 'campaign_run', { seeds: ['GET /', 'POST /cgi-bin/ota', 'AUTH root'], iterations: 500 });
      if (fuzzRes.ok) {
        const fo = fuzzRes.output as { execs: number; coverage: number[]; crashCount: number; guidance: string };
        citations.push({ server: 'fuzz-orchestrator-mcp', tool: 'campaign_run' });
        steps.push({
          id: 'fuzz-campaign',
          title: 'MCP Fuzz Campaign Execution',
          status: fo.crashCount > 0 ? 'warn' : 'done',
          detail: `${fo.execs} execs (${fo.guidance}), ${fo.coverage.length} basic blocks covered, ${fo.crashCount} crash signature(s) captured.`,
          href: '/attacks',
        });
      }
    }

    if (playbook === 'zero-day-deep-hunt' || playbook === 'full-device-sweep') {
      const probeText = p.data.probeText?.trim().slice(0, 16384) ?? '';
      const rawText = fwLoaded
        ? extractStrings(fwLoaded.data) + '\n' + Buffer.from(fwLoaded.data.slice(0, 131_072)).toString('latin1') + '\n' + probeText
        : probeText || (demoDataEnabled() ? DEMO_GRAPH : '');
      const taintPaths = traceTaint(inferCallGraphFromStrings(rawText));
      const sym = verifySymbolicConstraints(rawText, taintPaths);
      const crypto = auditFirmwareCrypto(rawText);
      const secrets = scanSecrets(rawText);
      const sinks = scanSinks(rawText);
      const elf = fwLoaded ? parseElf(fwLoaded.data) : null;
      const elfHard = fwLoaded && elf?.valid ? inspectElfHardening(fwLoaded.data) : null;
      const entropy = fwLoaded ? analyzeEntropy(fwLoaded.data) : null;
      const gatt = fuzzProtocol(BLE_GATT, buggyGattTarget(BLE_GATT), { iterations: 250 });
      const unsanitized = taintPaths.filter((x) => !x.sanitized).length;
      const cvesConfirmed = correlateCveSignals({
        sbomText: fwLoaded ? rawText : undefined,
        signalsText: `${rawText}\n${sinks.map((s) => s.sink).join(' ')}\n${elfHard?.issues.join(' ') ?? ''}\ngatt_bypass`,
      });
      if (targetDevice) {
        await recordDeviceTestEvent({
          orgId,
          deviceId: targetDevice.id,
          firmwareId: fwLoaded?.record.id ?? null,
          sessionId: sessionId ?? null,
          kind: 'zero-day-hunt',
          name: `Copilot Automated Hunt (${playbook})`,
          verdict: `${sinks.length} sinks · ${unsanitized} unsanitized taint · ${sym.exploitableCount} symbolic · ${cvesConfirmed.length} CVE(s)`,
          severity: sym.exploitableCount > 0 || unsanitized > 0 ? 'critical' : 'high',
          cvss: cvesConfirmed[0]?.cvss ?? 0,
          steps: [`Binary entropy=${entropy?.overallEntropy ?? 'probe'}`, `Crypto=${crypto.findings.length}`, `Secrets=${secrets.length}`, `GATT fuzz=${gatt.findings.length}`],
          cvesConfirmed,
          metrics: {
            playbook,
            sessionId: sessionId ?? null,
            cvssBasis: cvesConfirmed[0]?.cvssBasis ?? 'none',
          },
        });
      }
      steps.push({
        id: 'zero-day-corroboration',
        title: 'Zero-Day Taint, Symbolic & CVE Correlator',
        status: sym.exploitableCount > 0 || unsanitized > 0 || gatt.findings.length > 0 ? 'warn' : 'done',
        detail: `Unsanitized taint=${unsanitized}, Symbolic exploitable=${sym.exploitableCount}, Sinks=${sinks.length}, Crypto=${crypto.findings.length}, GATT bypass=${gatt.findings.length}, Correlated CVE references=[${cvesConfirmed.map((c) => c.cveId).join(', ') || 'none'}].`,
        href: targetDevice ? `/reports?deviceId=${encodeURIComponent(targetDevice.id)}` : '/reports',
      });
    }

    if (playbook === 'full-device-sweep' || playbook === 'zero-day-deep-hunt' || playbook === 'audit-endpoints') {
      const targets = playbook === 'audit-endpoints' ? devices : targetDevice ? [targetDevice] : [];
      if (targets.length === 0) {
        steps.push({
          id: 'endpoint-audit',
          title: 'IoT Endpoint Hardening Probe',
          status: 'skipped',
          detail: 'No registered devices in org yet — register/attest hardware on /devices.',
          href: '/devices',
        });
      } else {
        const reports = targets.map((d) =>
          auditDeviceEndpoint({
            deviceId: d.id,
            transport: d.transport as 'usb' | 'wifi' | 'ble' | 'zigbee' | 'zwave' | 'uart' | 'jtag',
            openPorts: p.data.openPorts ?? [443, 8883],
            tlsVersion: p.data.tlsVersion ?? 'TLSv1.3',
            secureBootEnabled: p.data.secureBootEnabled ?? true,
          })
        );
        const flagged = reports.filter((r) => r.overallPosture !== 'hardened').length;
        steps.push({
          id: 'endpoint-audit',
          title: `Endpoint Security Posture (${reports.length} device${reports.length === 1 ? '' : 's'})`,
          status: flagged > 0 ? 'warn' : 'done',
          detail: reports.map((r) => `${r.deviceId.slice(0, 8)} (${r.transport}): ${r.overallPosture} [risk ${r.trafficRiskScore}/100]`).join(' · '),
          href: '/audit',
        });
      }
    }

    if (playbook === 'full-device-sweep' || playbook === 'zero-day-deep-hunt' || playbook === 'triage-and-verify') {
      const demoGraph = demoDataEnabled();
      const realGraphText = fwLoaded
        ? extractStrings(fwLoaded.data)
        : (p.data.probeText?.trim().slice(0, 8192) ?? '');
      const graphText = demoGraph ? DEMO_GRAPH : realGraphText;
      const [graphRes, taintRes, siemChain, wd] = await Promise.all([
        demoGraph ? tool('graph-query-mcp', 'demo_graph', {}) : Promise.resolve({ ok: false as const }),
        graphText
          ? tool('symbolic-exec-mcp', 'trace_taint', { graphText: graphText.slice(0, 8192) })
          : Promise.resolve({ ok: false as const }),
        verifyAuditChainAsync(),
        runWatchdogCheck({ notify: false }),
      ]);
      if (graphRes.ok) citations.push({ server: 'graph-query-mcp', tool: 'demo_graph' });
      if (taintRes.ok) citations.push({ server: 'symbolic-exec-mcp', tool: 'trace_taint' });

      const currentFindings = pipelineRunId ? await listFindings(orgId, { limit: 100 }) : findings;
      const sortedFindings = [...currentFindings]
        .map((f) => ({
          id: f.id,
          title: f.title,
          prio: priorityOf({
            engines: f.corroborating_engines,
            epss: f.epss ?? undefined,
          }),
        }))
        .sort((a, b) => b.prio - a.prio);

      steps.push({
        id: 'triage-siem',
        title: 'Priority Triage & SIEM/Watchdog Check',
        status: !siemChain.intact || !wd.healthy ? 'warn' : 'done',
        detail: `${sortedFindings.length} finding(s) triaged${sortedFindings[0] ? ` (top P${sortedFindings[0].prio}: ${sortedFindings[0].title})` : ''}; SIEM chain ${siemChain.intact ? 'INTACT' : 'BROKEN'} (${siemChain.checked}); Watchdog p95=${wd.metrics.p95LatencyMs}ms.`,
        href: '/telemetry',
      });
    }

    await audit('copilot_automation', { orgId, userId: user.sub, targetId: sessionId ?? pipelineRunId ?? playbook, ip: req.ip });

    res.json({
      playbook,
      completedAt: new Date().toISOString(),
      sessionId,
      pipelineRunId,
      steps,
      citations,
      summary: `${playbook} finished (${steps.filter((s) => s.status === 'done').length} completed, ${steps.filter((s) => s.status === 'warn').length} warnings, ${steps.filter((s) => s.status === 'skipped').length} skipped).`,
    });
  } catch (e) {
    res.status(500).json({ error: 'Automation failed: ' + (e as Error).message });
  }
});

export default router;
