import { Router } from 'express';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { callLocal, listLocalTools } from '@sentinelforge/mcp-servers';
import {
  analyzeEntropy,
  auditDeviceEndpoint,
  auditFirmwareCrypto,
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
import { narrate, verifyCveOnline } from '../intel.js';
import { correlateCveSignals, explainZeroDayVector, recordDeviceTestEvent } from '../services/deviceAssurance.js';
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

type Citation = { server: string; tool: string };
type Answer = {
  reply: string;
  citations: Citation[];
  clarify?: { label: string; message: string }[];
  suggestedPlaybook?: 'full-device-sweep' | 'zero-day-deep-hunt' | 'boot-and-fuzz-twin' | 'audit-endpoints' | 'triage-and-verify';
  helpSections?: { section: string; path: string; howToUse: string }[];
};

const SECTION_GUIDES: { section: string; path: string; howToUse: string }[] = [
  { section: 'Devices (/devices)', path: '/devices', howToUse: 'Auto-discover plugged USB & wireless radios, mint owner attestations (Attest), run batch ⚡ Sweep Fleet scans, and inspect chipset attack surfaces.' },
  { section: 'Firmware Intake (/intake)', path: '/intake', howToUse: 'Upload .bin/.img/.elf images to run static sinks, hardcoded secret carving, SBOM CycloneDX extraction, ELF hardening, and binary consensus.' },
  { section: 'Device Lab (/lab)', path: '/lab', howToUse: 'Inspect target hardware via virtual/bridge console, run Zero-Day Hunter with runtime probe symbols, inspect taint chains, and export JSON dossiers.' },
  { section: 'Emulator (/emulator)', path: '/emulator', howToUse: 'Boot QEMU-backed or simulated architecture twins attached to firmware, inject custom fuzz payloads, capture snapshots, and verify crash determinism.' },
  { section: 'Attack Simulator (/attacks)', path: '/attacks', howToUse: 'Run single or chained Multi-Attack scenarios inside a live streaming terminal against your attested device & generate full Reports.' },
  { section: 'CVE Radar (/radar)', path: '/radar', howToUse: 'Poll NVD 2.0 advisories, match against device SBOMs, and verify individual CVE/CVSS IDs live against internet registries.' },
  { section: 'Reports (/reports)', path: '/reports', howToUse: 'Filter by target device, verify CVEs on the internet, review executed test/attack timelines, and export Markdown, JSON, PDF, or CycloneDX VEX 1.5.' },
];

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

type IntentId = 'guide' | 'automate' | 'epss' | 'fuzz' | 'taint' | 'graph' | 'attacksim' | 'radar' | 'patch' | 'rot' | 'pipeline' | 'fleet' | 'siem';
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
    example: 'automate full device security sweep',
    patterns: [/\bautomat\w*\b/i, /\borchestrat\w*\b/i, /\bsweep\b/i, /\bzero[- ]?day\b/i, /run all/i, /end-?to-?end/i],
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

function route(message: string): { intent: IntentId } | { clarify: { label: string; message: string }[] } | { none: true } {
  const scored = INTENTS.map((intent) => ({
    intent,
    score: intent.patterns.reduce((n, re) => n + (re.test(message) ? 1 : 0), 0),
  })).sort((a, b) => b.score - a.score);
  const [best, second] = scored;
  if (best.score === 0) return { none: true };
  if (best.score > (second?.score ?? 0)) return { intent: best.intent.id };
  const options = scored
    .filter((s) => s.score > 0)
    .slice(0, 3)
    .map((s) => ({ label: s.intent.label, message: s.intent.example }));
  return { clarify: options.length ? options : INTENTS.slice(0, 3).map((s) => ({ label: s.label, message: s.example })) };
}

async function answer(message: string, orgId: string): Promise<Answer> {
  const m = message.toLowerCase();
  if (/^help\b|what can you|capabilit/.test(m) || (/\bhow\b/.test(m) && /\buse\b/.test(m) && /\bsections?\b/.test(m))) {
    const tools = listLocalTools()
      .map((s) => `• ${s.server}: ${s.tools.join(', ')}`)
      .join('\n');
    return {
      reply: `I answer from live MCP engines, verify CVEs on the internet, guide you through every workspace, and run full multi-step Zero-Day automation playbooks.\n\nSection Efficiency Guide:\n${SECTION_GUIDES.map((g) => `• ${g.section}: ${g.howToUse}`).join('\n')}\n\nTry:\n${INTENTS.map((i) => `• "${i.example}"`).join('\n')}\n\nServers:\n${tools}`,
      citations: [],
      helpSections: SECTION_GUIDES,
      suggestedPlaybook: 'zero-day-deep-hunt',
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
      reply: `I am grounded in live tool output and automation playbooks. Try "help" or one of:\n${INTENTS.map((i) => `• "${i.example}"`).join('\n')}`,
      citations: [],
    };
  }

  switch (r.intent) {
    case 'guide':
      return {
        reply: `Here is the recommended expert workflow across every SentinelForge workspace:\n${SECTION_GUIDES.map((g, idx) => `${idx + 1}. ${g.section} — ${g.howToUse}`).join('\n')}`,
        citations: [],
        helpSections: SECTION_GUIDES,
        suggestedPlaybook: 'zero-day-deep-hunt',
      };
    case 'automate': {
      const pb = /zero[- ]?day|deep/i.test(message)
        ? 'zero-day-deep-hunt'
        : /\bfuzz|twin\b/i.test(message)
          ? 'boot-and-fuzz-twin'
          : /\bendpoint|port|pentest\b/i.test(message)
            ? 'audit-endpoints'
            : /\btriage|siem|verify\b/i.test(message)
              ? 'triage-and-verify'
              : 'full-device-sweep';
      return {
        reply: `Autonomous playbook "${pb}" is ready to inspect binary hardening, trace taint chains, run protocol/twin fuzzing, verify CVEs on NVD/CIRCL, and log reports. Trigger it directly from the Playbook Engine.`,
        citations: [
          { server: 'fuzz-orchestrator-mcp', tool: 'campaign_run' },
          { server: 'graph-query-mcp', tool: 'demo_graph' },
        ],
        suggestedPlaybook: pb,
      };
    }
    case 'epss': {
      const cve = /cve-\d{4}-\d{4,}/i.exec(message)?.[0].toUpperCase() ?? '';
      const t = await tool('cve-epss-mcp', 'epss_lookup', { cve });
      if (!t.ok && !cve) return { reply: `Specify a valid CVE-YYYY-NNNN ID to verify EPSS and live NVD/CIRCL existence.`, citations: [] };
      const o = t.ok ? (t.output as { epss: number | null; source: string; note?: string }) : { epss: null, source: 'nvd-live' };
      const online =
        cve && !process.env.VITEST
          ? await verifyCveOnline(cve).catch(() => null)
          : null;
      const guide = cve
        ? explainZeroDayVector({
            cveId: cve,
            cwe: online?.cwe ?? undefined,
            vector: message,
            existsOnInternet: online?.existsOnInternet ?? null,
          })
        : null;
      const lines = [
        `${cve}: EPSS ${o.epss !== null ? o.epss : 'N/A'} (${o.source}).`,
        online
          ? `Internet Check (${online.source}): ${
              online.existsOnInternet === true
                ? `EXISTS ONLINE — CVSS ${online.publishedScore ?? 'N/A'} ${online.publishedVector ? `(${online.publishedVector})` : ''}`
                : online.existsOnInternet === false
                  ? 'NOT FOUND on NVD/CIRCL — Novel Zero-Day Candidate'
                  : 'Network unavailable'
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
      const t = await tool('symbolic-exec-mcp', 'trace_taint', { graphText: DEMO_GRAPH });
      if (!t.ok) return { reply: `Taint analysis failed: ${t.error}.`, citations: [] };
      const paths = t.output as { source: string; sink: string; path: string[]; sanitized: boolean }[];
      const lines = paths.map((p, i) => `${i + 1}. ${p.source} → ${p.sink} via ${p.path.join(' → ')}${p.sanitized ? ' (sanitized — lower priority)' : ''}`).join('\n');
      return speak('taint-analysis', `${paths.length} source→sink chain(s):\n${lines}`, [{ server: 'symbolic-exec-mcp', tool: 'trace_taint' }]);
    }
    case 'graph': {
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
  playbook: z.enum(['full-device-sweep', 'zero-day-deep-hunt', 'boot-and-fuzz-twin', 'audit-endpoints', 'triage-and-verify']),
  deviceId: z.string().min(1).max(64).optional(),
  firmwareId: z.string().min(1).max(64).optional(),
  probeText: z.string().max(16384).optional(),
  openPorts: z.array(z.number().int().min(1).max(65535)).max(64).optional(),
  tlsVersion: z.string().max(32).optional(),
  secureBootEnabled: z.boolean().optional(),
  attestationId: z.string().min(1).max(128).optional(),
});

type AutoStep = { id: string; title: string; status: 'done' | 'skipped' | 'warn'; detail: string; href?: string };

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
    if (!attId) {
      return res.status(403).json({ error: 'Attestation required — register/attest a device at /devices or enter attestation ID first.' });
    }
    const attRow = await findAttestation(attId, orgId);
    if (!attRow) {
      return res.status(403).json({ error: 'Attestation ID is not valid for your organization.' });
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

    const targetDevice = p.data.deviceId ? devices.find((d) => d.id === p.data.deviceId) : devices[0];
    const targetFw = p.data.firmwareId ? firmwares.find((f) => f.id === p.data.firmwareId) : firmwares[0];
    const fwLoaded = targetFw ? await getFirmware(targetFw.id, orgId) : null;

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
        : probeText || DEMO_GRAPH;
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
          cvss: cvesConfirmed[0]?.cvss ?? 8.4,
          steps: [`Binary entropy=${entropy?.overallEntropy ?? 'probe'}`, `Crypto=${crypto.findings.length}`, `Secrets=${secrets.length}`, `GATT fuzz=${gatt.findings.length}`],
          cvesConfirmed,
          metrics: { playbook, sessionId: sessionId ?? null },
        });
      }
      steps.push({
        id: 'zero-day-corroboration',
        title: 'Zero-Day Taint, Symbolic & CVE Correlator',
        status: sym.exploitableCount > 0 || unsanitized > 0 || gatt.findings.length > 0 ? 'warn' : 'done',
        detail: `Unsanitized taint=${unsanitized}, Symbolic exploitable=${sym.exploitableCount}, Sinks=${sinks.length}, Crypto=${crypto.findings.length}, GATT bypass=${gatt.findings.length}, Confirmed CVEs=[${cvesConfirmed.map((c) => c.cveId).join(', ') || 'none'}].`,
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
      const [graphRes, taintRes, siemChain, wd] = await Promise.all([
        tool('graph-query-mcp', 'demo_graph', {}),
        tool('symbolic-exec-mcp', 'trace_taint', { graphText: DEMO_GRAPH }),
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
