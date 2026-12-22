// Resumable pipeline orchestrator — Temporal-style sequencing without the Temporal
// dependency yet (Module 2 runs stages in-process; the containerized/K8s + Temporal
// wiring is the documented follow-up). State is kept per runId so a crashed campaign
// resumes from the last done stage instead of re-acquiring.
import { randomUUID } from 'node:crypto';
import { publish } from './bus.js';
import { acquire, type FirmwareRecord } from './stages/acquisition.js';
import { planUnpack } from './stages/unpack.js';
import { describeStaticProcess, scanSecrets, scanSinks } from './stages/static.js';
import { buildSbom, buildVex, enrichSbomFromStrings, type Stage4Result } from './stages/sbom.js';
import { analyzeBinaryIntelligence, type BinaryIntelProfile } from './stages/binaryIntel.js';
import { verifySymbolicConstraints, type SymbolicAnalysisResult } from './stages/symbolic.js';
import { analyzeZeroDayHeuristics, type ProcessMetadata, type ZeroDayHeuristicReport } from './stages/zeroDayHeuristic.js';
import { assessZeroDayEvidence, type ZeroDayAssessmentReport } from './stages/zeroDayAssessment.js';
import { predictFirmwareVulnerability, type MlVulnerabilityReport } from './stages/mlVulnDetector.js';
import { auditFirmwareCrypto, type CryptoAuditReport } from './stages/cryptoAudit.js';
import { auditKernelAndServices, type KernelAuditReport } from './stages/kernelAudit.js';
import { verifyRootOfTrust, type RoTEvidence, type RoTReport } from './stages/rootOfTrust.js';
import { startSession, type BootSession, type EmulatorConfig } from './stages/emulator.js';
import { parseCallGraph, traceTaint, type TaintPath } from './stages/taint.js';
import { type FuzzResult } from './stages/fuzz.js';
import { correlate, type ScoredFinding } from './stages/consensus.js';
import { verifyPatch, type PatchReport } from './stages/patchVerify.js';
import {
  analyzeEntropy,
  carveGzip,
  extractStrings,
  inspectElfHardening,
  parseElf,
  type ElfHardening,
  type ElfInfo,
  type EntropySummary,
  type GzipMember,
} from './stages/binary.js';
import { type ProtoFinding } from './stages/protocol.js';
import { offload, getPoolInfo } from './pool.js';

export type PipelineStage = 'acquisition' | 'unpack' | 'static' | 'sbom' | 'root-of-trust' | 'discovery' | 'network' | 'report';

export const PIPELINE_ORDER: PipelineStage[] = [
  'acquisition',
  'unpack',
  'static',
  'sbom',
  'root-of-trust',
  'discovery',
  'network',
  'report',
];

export type StageStatus = 'pending' | 'running' | 'done' | 'failed' | 'skipped';

// Round 15 — real throughput observability: every run records its wall time,
// per-stage durations, and engine throughput (fuzz execs/sec), plus how the
// CPU-bound jobs actually executed (worker threads vs inline fallback).
export type RunMetrics = {
  wallMs: number;
  stageMs: Partial<Record<PipelineStage, number>>;
  jobsDispatched: number; // CPU jobs sent through the pool (any mode)
  poolMode: string; // 'threads' | 'inline' | 'uninitialized' — real mode used
  staticTextBytes: number;
  fuzzExecsPerSec: number | null; // fuzz throughput when the fuzz job ran
  protocolExecs: number | null;
  findingsCount: number;
};

export type RunState = {
  runId: string;
  firmware: FirmwareRecord;
  stages: Record<PipelineStage, StageStatus>;
  metrics: RunMetrics;
  artifacts: {
    sbom?: Stage4Result['sbom'];
    vex?: Stage4Result['vex'];
    intel?: BinaryIntelProfile;
    symbolic?: SymbolicAnalysisResult;
    crypto?: CryptoAuditReport;
    kernel?: KernelAuditReport;
    zeroDayHeuristics?: ZeroDayHeuristicReport;
    zeroDayAssessment?: ZeroDayAssessmentReport;
    mlReport?: MlVulnerabilityReport;
    processTrace?: ProcessMetadata[];
    binary?: {
      elf?: ElfInfo | { valid: false; reason: string };
      hardening?: ElfHardening | null;
      entropy?: EntropySummary;
      gzipMembers?: GzipMember[];
    };
  };
  findings: { secrets: ReturnType<typeof scanSecrets>; sinks: ReturnType<typeof scanSinks> };
  taintPaths: TaintPath[];
  fuzz: FuzzResult | null;
  protocolFindings: ProtoFinding[];
  consensus: ScoredFinding[]; // consensus-scored, priority-ordered — the analyst queue
  patchVerdict: PatchReport | null; // set when a prior build is supplied for comparison
  rotReport: RoTReport | null;
  emulator: BootSession | null; // live twin backing discovery + N-day re-runs (Module 4)
  handoff: string | null; // what the next module (discovery) receives
  updatedAt: string;
};

const runs = new Map<string, RunState>();

export function getRun(runId: string): RunState | undefined {
  return runs.get(runId);
}

export type DiscoveryOpts = {
  callGraphText?: string; // `caller -> callee` edges (Ghidra export in prod)
  fuzzIterations?: number; // fuzz the demo harness; prod targets plug in via workers API
  fuzzHarness?: 'demo'; // explicit opt-in only — never fabricate crashes silently
  fuzzSeeds?: string[];
  protocol?: { machine: 'ble-gatt' | 'mqtt' | 'modbus'; iterations?: number; target?: 'demo-buggy' | 'reference' };
};

export type PatchCompareOpts = {
  oldRaw: Uint8Array;
  newRaw: Uint8Array;
  oldText?: string;
  newText?: string;
  vulnSink?: string;
  oldVersion?: string;
  newVersion?: string;
};

export async function runPipeline(
  raw: Uint8Array,
  meta: { version: string; id?: string; orgId?: string },
  opts: {
    resumeFrom?: PipelineStage;
    textForStatic?: string;
    rotEvidence?: RoTEvidence;
    emulatorConfig?: EmulatorConfig;
    discovery?: DiscoveryOpts;
    patchCompare?: PatchCompareOpts;
  } = {}
): Promise<RunState> {
  const runId = randomUUID();
  const firmware = acquire(raw, meta);
  const startedAt = performance.now();
  const metrics: RunMetrics = {
    wallMs: 0,
    stageMs: {},
    jobsDispatched: 0,
    poolMode: 'unknown',
    staticTextBytes: 0,
    fuzzExecsPerSec: null,
    protocolExecs: null,
    findingsCount: 0,
  };
  const state: RunState = {
    runId,
    firmware,
    stages: Object.fromEntries(PIPELINE_ORDER.map((s) => [s, 'pending'])) as Record<PipelineStage, StageStatus>,
    metrics,
    artifacts: {},
    findings: { secrets: [], sinks: [] },
    taintPaths: [],
    fuzz: null,
    protocolFindings: [],
    consensus: [],
    patchVerdict: null,
    rotReport: null,
    emulator: null,
    handoff: null,
    updatedAt: new Date().toISOString(),
  };
  runs.set(runId, state);

  const done = (s: PipelineStage, status: StageStatus = 'done', data?: unknown) => {
    state.stages[s] = status;
    state.updatedAt = new Date().toISOString();
    publish({ type: status === 'done' ? 'stage.done' : 'stage.failed', firmwareId: firmware.id, runId, stage: s, ...(data !== undefined ? { data } : {}) });
  };

  // Stage wrapper: status transitions + per-stage duration + optional payload
  // on the done event. Stage bodies write to DISJOINT parts of the run state,
  // so tiers below can safely run concurrently.
  const runStage = async (s: PipelineStage, fn: () => Promise<unknown> | unknown): Promise<void> => {
    state.stages[s] = 'running';
    publish({ type: 'stage.started', firmwareId: firmware.id, runId, stage: s });
    const t0 = performance.now();
    const data = await fn();
    metrics.stageMs[s] = Math.round((performance.now() - t0) * 1000) / 1000; // µs-resolution
    done(s, 'done', data);
  };

  const order: PipelineStage[] = ['acquisition', 'unpack', 'static', 'sbom'];
  const startAt = opts.resumeFrom ? order.indexOf(opts.resumeFrom) : 0;

  // unpack computes the layout once; sbom reuses it instead of re-planning the
  // same bytes (the duplicate planUnpack call was pure wasted work). Resume
  // runs that skip unpack recompute it exactly as before. Printable strings
  // are likewise extracted once and shared by static, sbom, binary-intel,
  // symbolic, crypto, kernel and zero-day stages.
  let plan: ReturnType<typeof planUnpack> | null = null;
  let cachedText: string | null = null;
  const textOf = (): string => {
    if (cachedText === null) cachedText = opts.textForStatic ?? extractStrings(raw);
    return cachedText;
  };
  const planOf = (): ReturnType<typeof planUnpack> => {
    if (!plan) plan = planUnpack(raw);
    return plan;
  };

  try {
    // acquisition
    if (startAt <= 0) {
      state.stages.acquisition = 'running';
      publish({ type: 'stage.started', firmwareId: firmware.id, runId, stage: 'acquisition' });
      done('acquisition');
    }
    // unpack
    if (startAt <= 1) {
      await runStage('unpack', () => {
        plan = planUnpack(raw); // plan recorded; containerized worker executes extraction
        // Real parsing where the pure-TS decoders reach: ELF headers + gzip members.
        const kinds = new Set(plan.hits.map((h) => h.kind));
        const binary: NonNullable<typeof state.artifacts.binary> = {
          entropy: analyzeEntropy(raw),
        };
        if (kinds.has('elf')) {
          binary.elf = parseElf(raw);
          binary.hardening = inspectElfHardening(raw);
        }
        if (kinds.has('gzip')) binary.gzipMembers = carveGzip(raw);
        if (Object.keys(binary).length) state.artifacts.binary = binary;
        return { planHits: plan.hits.length };
      });
    }
    if (startAt <= 2) {
      // TIER 1 — independent analyses run concurrently (worker threads in the
      // compiled package; inline interleaving otherwise): static/secrets scan,
      // sbom/vex build, root-of-trust verification, patch comparison.
      const tier1: Promise<void>[] = [];
      tier1.push(
        runStage('static', async () => {
          // Round 33: an uploaded image has no text sidecar, so the static stage
          // carves printable strings out of the real bytes. Previously the
          // fallback was '' — a real firmware image produced zero findings.
          const text = textOf();
          metrics.staticTextBytes = text.length;
          if (text) {
            metrics.jobsDispatched++;
            const r = await offload({ kind: 'static', text });
            if (r.kind === 'static') {
              state.findings.secrets = r.secrets;
              state.findings.sinks = r.sinks;
            }
          } else {
            state.findings.secrets = [];
            state.findings.sinks = [];
          }
          return { secrets: state.findings.secrets.length, sinks: state.findings.sinks.length };
        }),
      );
      tier1.push(
        runStage('sbom', () => {
          const hits = planOf().hits;
          const text = textOf();
          const sbom = buildSbom(firmware, enrichSbomFromStrings(text, hits));
          const vex = buildVex([]);
          state.artifacts.sbom = sbom;
          state.artifacts.vex = vex;
          return { components: sbom.components.length };
        }),
      );
      if (opts.rotEvidence)
        tier1.push(
          runStage('root-of-trust', () => {
            state.rotReport = verifyRootOfTrust(opts.rotEvidence!);
            return { passed: state.rotReport.passed };
          }),
        );
      if (opts.patchCompare)
        tier1.push(
          runStage('report', () => {
            state.patchVerdict = verifyPatch(opts.patchCompare!);
            return { patch: state.patchVerdict.verdict };
          }),
        );
      await Promise.all(tier1);
    } else {
      // resume directly into sbom (resumeFrom = 'sbom' re-runs it)
      await runStage('sbom', () => {
        const hits = planOf().hits;
        const text = textOf();
        const sbom = buildSbom(firmware, enrichSbomFromStrings(text, hits));
        const vex = buildVex([]);
        state.artifacts.sbom = sbom;
        state.artifacts.vex = vex;
        return { components: sbom.components.length };
      });
    }

    // live twin (Module 4) — open a session when a config is supplied so the
    // discovery engine (Module 5) has snapshot/replay support. This is a dry-run
    // session unless the caller launched the image itself; nothing here claims a
    // kernel booted.
    if (opts.emulatorConfig) {
      state.emulator = startSession(opts.emulatorConfig);
      publish({ type: 'stage.started', firmwareId: firmware.id, runId, stage: 'discovery', data: { emulator: state.emulator.id } });
    }

    // discovery (Modules 5–6) — taint first (its sinks steer the fuzzer), then
    // fuzz and protocol fuzz CONCURRENTLY (both CPU jobs go through the pool),
    // then consensus over everything.
    if (opts.discovery) {
      const d = opts.discovery;
      await runStage('discovery', async () => {
        if (d.callGraphText) state.taintPaths = traceTaint(parseCallGraph(d.callGraphText));
        const sub: Promise<void>[] = [];
        if (d.fuzzHarness === 'demo') {
          sub.push(
            (async () => {
              metrics.jobsDispatched++;
              const r = await offload({
                kind: 'fuzz',
                seeds: d.fuzzSeeds ?? ['GET /', 'GET /admin'],
                iterations: d.fuzzIterations ?? 2000,
                sinkHints: state.taintPaths.map((t) => t.sink),
              });
              if (r.kind === 'fuzz') {
                state.fuzz = r.result;
                metrics.fuzzExecsPerSec = r.ms > 0 ? Math.round((r.result.execs / r.ms) * 1000) : null;
              }
            })(),
          );
        }
        if (d.protocol) {
          const proto = d.protocol;
          sub.push(
            (async () => {
              metrics.jobsDispatched++;
              const r = await offload({ kind: 'protocol-fuzz', machine: proto.machine, target: proto.target ?? 'reference', iterations: proto.iterations ?? 2000 });
              if (r.kind === 'protocol-fuzz') {
                state.protocolFindings = r.findings;
                metrics.protocolExecs = r.execs;
              }
            })(),
          );
        }
        await Promise.all(sub);
        state.consensus = correlate({
          taintPaths: state.taintPaths,
          fuzzCrashes: (state.fuzz?.crashes ?? []).map((c) => ({ reason: c.reason, inputHex: c.inputHex })),
          sinks: state.findings.sinks,
          secrets: state.findings.secrets,
          snapshotRef: state.emulator?.snapshots.at(-1)?.id ?? null,
        });
        return {
          taintPaths: state.taintPaths.length,
          fuzzExecs: state.fuzz?.execs ?? 0,
          protocolFindings: state.protocolFindings.length,
          consensus: state.consensus.length,
        };
      });
    }

    // Round 33 — static-only runs need a verdict too. correlate() used to live
    // exclusively inside the discovery branch, so a real uploaded image was
    // unpacked and scanned, produced sinks and secrets, and then handed off
    // ZERO consensus rows: nothing persisted, nothing on the queue. Consensus
    // over whatever evidence exists is the correct behaviour; discovery merely
    // adds more evidence to the same function.
    if (!opts.discovery && (state.findings.sinks.length > 0 || state.findings.secrets.length > 0)) {
      state.consensus = correlate({
        taintPaths: [],
        fuzzCrashes: [],
        sinks: state.findings.sinks,
        secrets: state.findings.secrets,
        snapshotRef: null,
      });
    }

    const intelText = textOf();
    state.artifacts.intel = analyzeBinaryIntelligence({
      text: intelText,
      elf: state.artifacts.binary?.elf,
      hardening: state.artifacts.binary?.hardening,
      entropy: state.artifacts.binary?.entropy,
      sinks: state.findings.sinks,
      sbom: state.artifacts.sbom?.components.map((c) => ({
        type: (c.type === 'library' || c.type === 'operating-system' ? c.type : 'firmware') as 'library' | 'operating-system' | 'firmware',
        name: c.name,
        version: c.version,
        purl: c.purl,
        evidence: 'sbom',
      })),
    });
    state.artifacts.symbolic = verifySymbolicConstraints(intelText, state.taintPaths);
    state.artifacts.crypto = auditFirmwareCrypto(intelText);
    state.artifacts.kernel = auditKernelAndServices(intelText);
    state.artifacts.zeroDayHeuristics = analyzeZeroDayHeuristics({ text: intelText, binary: raw });
    state.artifacts.zeroDayAssessment = assessZeroDayEvidence({
      heuristics: state.artifacts.zeroDayHeuristics,
      symbolic: state.artifacts.symbolic,
      taintPaths: state.taintPaths,
      fuzzCrashes: state.fuzz?.crashes ?? [],
      protocolFindings: state.protocolFindings.length,
      hardening: state.artifacts.binary?.hardening ?? null,
      entropy: state.artifacts.binary?.entropy,
      crypto: state.artifacts.crypto,
      kernel: state.artifacts.kernel,
    });
    const sanitizedTaintRatio =
      state.taintPaths.length > 0
        ? state.taintPaths.filter((p) => p.sanitized).length / state.taintPaths.length
        : undefined;
    state.artifacts.mlReport = predictFirmwareVulnerability({
      text: intelText,
      binary: raw,
      hardening: state.artifacts.binary?.hardening ?? null,
      entropy: state.artifacts.binary?.entropy ?? null,
      sanitizedTaintRatio,
    });

    const trace: ProcessMetadata[] = [
      {
        stage: 'acquisition',
        algorithm: 'SHA-256 firmware hashing & metadata indexing',
        inputsAnalyzed: [`raw(${raw.length} bytes)`],
        checksExecuted: 1,
        decisionRule: 'Computes deterministic SHA-256 digest and binds firmware version/org metadata.',
      },
      {
        stage: 'unpack',
        algorithm: 'Container signature carving, ELF header/hardening parser & Shannon entropy profiler',
        inputsAnalyzed: [`raw(${raw.length} bytes)`],
        checksExecuted: 4,
        decisionRule: 'Identifies embedded containers/gzip members, inspects ELF PIE/NX/RELRO, and flags high-entropy packing.',
      },
      describeStaticProcess(metrics.staticTextBytes),
      {
        stage: 'sbom',
        algorithm: 'CycloneDX 1.5 SBOM & VEX builder from strings and container hits',
        inputsAnalyzed: [`components(${state.artifacts.sbom?.components.length ?? 0})`],
        checksExecuted: 1,
        decisionRule: 'Infers embedded libraries and versions from carved binary banners.',
      },
    ];
    if (state.artifacts.intel?.process) trace.push(state.artifacts.intel.process);
    if (state.artifacts.symbolic?.process) trace.push(state.artifacts.symbolic.process);
    if (state.artifacts.zeroDayHeuristics?.process) trace.push(state.artifacts.zeroDayHeuristics.process);
    if (state.artifacts.zeroDayAssessment?.process) trace.push(state.artifacts.zeroDayAssessment.process);
    if (state.artifacts.mlReport?.process) trace.push(state.artifacts.mlReport.process);
    state.artifacts.processTrace = trace;

    // hand-off (Module 7+ owns graph/report — pipeline just sequences them per spec §5)
    state.handoff =
      `report ← ${state.consensus.length} consensus finding(s), ${state.protocolFindings.length} protocol finding(s)` +
      (state.rotReport ? `; rot=${state.rotReport.passed ? 'pass' : 'FAIL'}` : ' (rot pending)') +
      (state.patchVerdict ? `; patch=${state.patchVerdict.verdict}` : '');
    publish({ type: 'handoff.discovery', firmwareId: firmware.id, runId, data: { findings: state.consensus.length } });
  } catch (e) {
    const cur = (Object.entries(state.stages).find(([, v]) => v === 'running')?.[0] ?? 'acquisition') as PipelineStage;
    done(cur, 'failed');
    throw e;
  } finally {
    metrics.wallMs = Math.round((performance.now() - startedAt) * 10) / 10;
    metrics.poolMode = getPoolInfo().mode;
    metrics.findingsCount = state.consensus.length;
    state.metrics = metrics;
    state.updatedAt = new Date().toISOString();
    publish({ type: 'pipeline.metrics', firmwareId: firmware.id, runId, data: metrics });
  }
  return state;
}
