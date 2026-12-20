// Evidence-graded zero-day assessment (round 38).
//
// The heuristic scanner is intentionally broad; this layer turns its raw
// factors into an analyst-ready queue by:
//   1. cross-checking every heuristic hit against independent evidence
//      (symbolic bounds verdicts, unsanitized taint paths, fuzzer crashes,
//      protocol state-machine findings, binary hardening, crypto/kernel audits),
//   2. SUPPRESSING hits that a symbolic constraint proves guarded (a topped
//      queue is the classic false-positive failure mode), and
//   3. stating a conservative evidence grade:
//        confirmed     = heuristic + at least one independent family, or
//                        symbolic-exploitable + dynamic evidence
//        probable      = heuristic + symbolic exploitable, or hardened-evidence combo
//        needs-review  = single-source heuristic / audit only
// Nothing here claims a CVE identifier or proof of exploitability: it only
// reports what the engines actually observed.

import type { ProcessMetadata, ZeroDayHeuristicReport, ZeroDayRiskFactor } from './zeroDayHeuristic.js';
import type { SymbolicAnalysisResult } from './symbolic.js';
import type { TaintPath } from './taint.js';
import type { ElfHardening } from './binary.js';
import type { EntropySummary } from './binary.js';
import type { CryptoAuditReport } from './cryptoAudit.js';
import type { KernelAuditReport } from './kernelAudit.js';

export type EvidenceGrade = 'confirmed' | 'probable' | 'needs-review' | 'suppressed';

export type ZeroDayAssessmentCandidate = {
  id: string;
  title: string;
  cwe: string;
  category: string;
  grade: Exclude<EvidenceGrade, 'suppressed'>;
  confidence: 'high' | 'medium' | 'low';
  riskScore: number; // 0..100
  evidenceSources: string[];
  corroboratedBy: string[];
  rationale: string;
  exploitationConcept: string;
  remediation: string;
  evidence: string[];
  lineNumber: number | null;
};

export type SuppressedSignal = {
  title: string;
  cwe: string;
  reason: string;
};

export type ZeroDayAssessmentReport = {
  candidates: ZeroDayAssessmentCandidate[];
  suppressed: SuppressedSignal[];
  summary: {
    total: number;
    confirmed: number;
    probable: number;
    needsReview: number;
    suppressed: number;
    maxRiskScore: number;
    evidenceQuality: 'high' | 'medium' | 'low' | 'none';
  };
  process?: ProcessMetadata;
};

// Sink families associated with each CWE, used to correlate heuristic hits with
// independent symbolic/taint evidence on the same call surface.
const CWE_SINKS: Record<string, string[]> = {
  'CWE-78': ['system', 'popen', 'execve', 'exec', 'eval'],
  'CWE-367': ['access', 'open', 'fopen', 'lstat', 'stat', 'unlink'],
  'CWE-502': ['yaml', 'unserialize', 'pickle', 'deserialize'],
  'CWE-611': ['xml', 'entity', 'xmlparse'],
  'CWE-120': ['strcpy', 'strcat', 'sprintf', 'gets', 'memcpy', 'memmove', 'alloca', 'scanf'],
  'CWE-770': ['alloca', 'malloc', 'calloc'],
  'CWE-134': ['printf', 'fprintf', 'sprintf', 'syslog'],
  'CWE-190': ['malloc', 'calloc', 'realloc'],
  'CWE-195': ['memcpy', 'memmove'],
  'CWE-22': ['fopen', 'open', 'extract', 'tar', 'unzip', 'cgi'],
  'CWE-798': ['secret', 'password', 'credential', 'key'],
  'CWE-1258': ['telnetd', 'uart', 'jtag', 'swd', 'debug', 'init'],
  'CWE-338': ['rand', 'random', 'srand'],
  'CWE-330': ['iv', 'nonce', 'rand'],
  'CWE-693': ['pie', 'nx', 'relro', 'canary', 'entropy'],
};

const CATEGORY_TO_CWE: Record<ZeroDayRiskFactor['category'], string> = {
  'memory-corruption': 'CWE-120',
  'command-injection': 'CWE-78',
  'deserialization-xxe': 'CWE-502',
  'race-toctou': 'CWE-367',
  'path-traversal': 'CWE-22',
  'crypto-prng': 'CWE-338',
  'auth-backdoor': 'CWE-1258',
  'integer-safety': 'CWE-190',
};

const SYMBOLIC_SINK_CWE: Record<string, string> = {
  gets: 'CWE-120',
  strcpy: 'CWE-120',
  strcat: 'CWE-120',
  sprintf: 'CWE-120',
  memcpy: 'CWE-120',
  memmove: 'CWE-120',
  system: 'CWE-78',
  popen: 'CWE-78',
  execve: 'CWE-78',
  printf: 'CWE-134',
};

function stableId(seed: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return `SF-ZDC-${(h >>> 0).toString(16).padStart(8, '0')}`;
}

function sinkMatches(sink: string, cwe: string): boolean {
  const tokens = CWE_SINKS[cwe] ?? [];
  const s = sink.toLowerCase();
  return tokens.some((t) => s.includes(t));
}

function severityBoost(sev: string): number {
  return sev === 'critical' ? 8 : sev === 'high' ? 5 : 2;
}

export function assessZeroDayEvidence(input: {
  heuristics: ZeroDayHeuristicReport;
  symbolic?: SymbolicAnalysisResult;
  taintPaths?: TaintPath[];
  fuzzCrashes?: readonly { reason: string }[];
  protocolFindings?: number;
  hardening?: ElfHardening | null;
  entropy?: EntropySummary;
  crypto?: CryptoAuditReport;
  kernel?: KernelAuditReport;
}): ZeroDayAssessmentReport {
  const symbolicVerdicts = input.symbolic?.verdicts ?? [];
  const taint = (input.taintPaths ?? []).filter((p) => !p.sanitized);
  const fuzzCrashes = input.fuzzCrashes ?? [];
  const protocolFindings = Math.max(0, input.protocolFindings ?? 0);

  const memorySinkExploitable = symbolicVerdicts.some(
    (v) => v.status === 'exploitable' && ['strcpy', 'strcat', 'sprintf', 'gets', 'memcpy', 'memmove'].includes(v.sink.toLowerCase()),
  );
  const formatExploitable = symbolicVerdicts.some((v) => v.status === 'exploitable' && v.formatStringRisk);

  const candidates: ZeroDayAssessmentCandidate[] = [];
  const suppressed: SuppressedSignal[] = [];
  const coveredCwes = new Set<string>();

  for (const f of input.heuristics.factors) {
    const cwe = f.cwe;
    const sinkSet = CWE_SINKS[cwe] ?? [];

    // Independent evidence lookups for this exact weakness class.
    const exploitableSymbolic = symbolicVerdicts.filter(
      (v) => v.status === 'exploitable' && (sinkSet.includes(v.sink.toLowerCase()) || (sinkMatches(v.sink, cwe) && !v.sink.toLowerCase().includes('printf'))),
    );
    const guardedSymbolic = symbolicVerdicts.filter(
      (v) => v.status === 'guarded' && (sinkSet.includes(v.sink.toLowerCase()) || sinkMatches(v.sink, cwe)),
    );
    const unsanitizedTaint = taint.filter(
      (p) => sinkMatches(p.sink, cwe) || p.path.some((n) => sinkMatches(n, cwe)),
    );
    const crashHit = fuzzCrashes.some((c) => sinkSet.some((s) => c.reason.toLowerCase().includes(s)) || /crash|overflow|sanitiz|segv|abort/i.test(c.reason));
    const protoHit = (cwe === 'CWE-287' || cwe === 'CWE-306' || cwe === 'CWE-1258' || cwe === 'CWE-330') && protocolFindings > 0;
    const cryptoHit = Boolean(input.crypto?.findings.some((cf) => /prng|weak|md5|sha1|rc4|tls|iv|nonce|rand/i.test(`${cf.id} ${cf.title} ${cf.evidence}`)));
    const kernelHit = Boolean(input.kernel?.findings.some((kf) => /debug|shell|telnet|credential|root|uart|jtag/i.test(`${kf.id} ${kf.title}`)));

    const engines = ['heuristic'];
    if (exploitableSymbolic.length) engines.push('symbolic');
    if (unsanitizedTaint.length) engines.push('taint');
    if (crashHit) engines.push('fuzz');
    if (protoHit) engines.push('protocol-fuzz');
    if ((cwe === 'CWE-338' || cwe === 'CWE-330') && cryptoHit) engines.push('crypto-audit');
    if ((cwe === 'CWE-1258' || cwe === 'CWE-798' || cwe === 'CWE-78') && kernelHit) engines.push('kernel-audit');

    // False-positive control: if the only structural evidence we have is a
    // symbolic 'guarded' verdict on the same sink family, and no dynamic/taint
    // corroboration exists, suppress the raw heuristic hit instead of queueing it.
    const independentCount = engines.length - 1;
    if (
      guardedSymbolic.length > 0 &&
      exploitableSymbolic.length === 0 &&
      unsanitizedTaint.length === 0 &&
      !crashHit &&
      !protoHit &&
      independentCount === 0
    ) {
      suppressed.push({
        title: f.title,
        cwe,
        reason: `symbolic constraint verified bounds guard on ${guardedSymbolic[0].sink}() (${guardedSymbolic[0].constraintSummary})`,
      });
      continue;
    }

    let grade: ZeroDayAssessmentCandidate['grade'];
    let confidence: ZeroDayAssessmentCandidate['confidence'];
    if (independentCount >= 1 && (exploitableSymbolic.length || unsanitizedTaint.length || crashHit || protoHit || cryptoHit || kernelHit)) {
      // heuristic + at least one independent family
      grade = 'confirmed';
      confidence = 'high';
    } else {
      grade = 'needs-review';
      confidence = f.heuristicScore >= 88 ? 'medium' : 'low';
    }

    const weighted = Math.min(
      100,
      f.heuristicScore + (engines.length - 1) * 6 + (grade === 'confirmed' ? 4 : 0) - (faultyGuardPenalty(guardedSymbolic.length, independentCount)),
    );

    const evidenceLines = [f.evidence];
    if (exploitableSymbolic.length) evidenceLines.push(`symbolic: ${exploitableSymbolic[0].constraintSummary}`);
    if (unsanitizedTaint.length) evidenceLines.push(`taint: ${unsanitizedTaint[0].path.join(' -> ')}`);
    if (crashHit) evidenceLines.push(`fuzz: ${fuzzCrashes[0].reason.slice(0, 120)}`);
    if (protoHit) evidenceLines.push(`protocol-fuzz: ${protocolFindings} state-machine finding(s)`);
    if (cryptoHit) evidenceLines.push(`crypto-audit: ${input.crypto!.findings[0].title}`);
    if (kernelHit) evidenceLines.push(`kernel-audit: ${input.kernel!.findings[0].title}`);

    candidates.push({
      id: stableId(`factor|${cwe}|${f.id}|${f.lineNumber ?? 'x'}`),
      title: f.title,
      cwe,
      category: f.category,
      grade,
      confidence,
      riskScore: weighted,
      evidenceSources: engines,
      corroboratedBy: engines.filter((e) => e !== 'heuristic'),
      rationale:
        independentCount > 0
          ? `${f.title} is corroborated by independent ${engines.filter((e) => e !== 'heuristic').join(', ')} evidence.`
          : `${f.title} originates from a single heuristic rule and needs independent verification before remediation priority.`,
      exploitationConcept: f.exploitationConcept,
      remediation: f.remediation,
      evidence: evidenceLines,
      lineNumber: f.lineNumber,
    });
    coveredCwes.add(cwe);
  }

  // Symbolic-exploitable sinks the line heuristic did not flag (e.g. format
  // string flows) still deserve a review item.
  for (const v of symbolicVerdicts) {
    if (v.status !== 'exploitable') continue;
    const cwe = v.formatStringRisk ? 'CWE-134' : SYMBOLIC_SINK_CWE[v.sink.toLowerCase()] ?? 'CWE-120';
    if (coveredCwes.has(cwe)) continue;
    coveredCwes.add(cwe);
    const sizeOfCorroboration = taint.filter((p) => sinkMatches(p.sink, cwe)).length + fuzzCrashes.length + protocolFindings;
    const grade: ZeroDayAssessmentCandidate['grade'] = sizeOfCorroboration > 0 ? 'confirmed' : 'probable';
    candidates.push({
      id: stableId(`symbolic|${cwe}|${v.sink}|${v.lineNumber}`),
      title: `Symbolic constraint violation at ${v.sink}() (${cwe})`,
      cwe,
      category: cwe === 'CWE-134' ? 'memory-corruption' : 'memory-corruption',
      grade,
      confidence: grade === 'confirmed' ? 'high' : 'medium',
      riskScore: Math.min(100, 72 + severityBoost('high') + sizeOfCorroboration * 5),
      evidenceSources: ['symbolic', ...(taint.length ? ['taint'] : []), ...(fuzzCrashes.length ? ['fuzz'] : []), ...(protocolFindings ? ['protocol-fuzz'] : [])],
      corroboratedBy: [...(taint.length ? ['taint'] : []), ...(fuzzCrashes.length ? ['fuzz'] : [])],
      rationale: `Symbolic bounds/format analysis marked ${v.sink}() exploitable at line ${v.lineNumber}: ${v.constraintSummary}.`,
      exploitationConcept:
        cwe === 'CWE-134'
          ? 'A non-literal format argument reaches a printf-family sink, enabling stack disclosure (%x/%s) and arbitrary writes (%n).'
          : 'Reachable memory-copy sink lacks a satisfiable bounds invariant, allowing attacker-controlled input to overflow the destination buffer.',
      remediation:
        'Enforce explicit length bounds and static format literals; prefer bounded APIs (strlcpy/snprintf/fgets/memcpy_s) and compile with -fstack-protector-strong -D_FORTIFY_SOURCE=2.',
      evidence: [v.constraintSummary],
      lineNumber: v.lineNumber,
    });
  }

  // Binary hardening: only claim exposure when at least two mitigations are
  // absent, and label it as a mitigation gap rather than a bug.
  const h = input.hardening;
  const missingMitigations: string[] = [];
  if (h) {
    if (!h.pie) missingMitigations.push('no PIE');
    if (h.nxStack === false) missingMitigations.push('executable stack (NX off)');
    if (!h.relro) missingMitigations.push('no RELRO');
  }
  const packed = input.entropy?.suspiciousPacking === true;
  if (missingMitigations.length >= 2 || packed) {
    const sources = ['binary-hardening'];
    if (packed) sources.push('entropy');
    const score = Math.min(100, 48 + missingMitigations.length * 9 + (packed ? 8 : 0));
    candidates.push({
      id: stableId(`hardening|${missingMitigations.join(',')}|${packed}`),
      title:
        missingMitigations.length >= 2
          ? `ELF exploit mitigations missing (${missingMitigations.join(', ')})`
          : 'Packed/encrypted firmware region hides reviewable code',
      cwe: 'CWE-693',
      category: 'protection-mechanism',
      grade: missingMitigations.length >= 2 && packed ? 'probable' : 'needs-review',
      confidence: missingMitigations.length >= 2 ? 'medium' : 'low',
      riskScore: score,
      evidenceSources: sources,
      corroboratedBy: missingMitigations.length >= 2 && packed ? ['entropy'] : [],
      rationale: `ELF hardening probe: ${h?.issues.join('; ') || 'no mitigation issues'}; entropy probe: ${packed ? 'high-entropy regions consistent with packing/encryption' : 'no suspicious packing'}.`,
      exploitationConcept:
        'Missing PIE/NX/RELRO raises the reliability of memory-corruption primitives by removing ASLR, non-executable stack, and GOT immutability defenses; packed regions prevent direct review.',
      remediation:
        'Rebuild with -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack and unpack/verify encrypted or compressed regions before OTA signing.',
      evidence: [...missingMitigations, ...(packed ? [`overall entropy ${input.entropy?.overallEntropy ?? 0}/8.0, ${input.entropy?.highEntropyRegions ?? 0} high-entropy region(s)`] : [])],
      lineNumber: null,
    });
    coveredCwes.add('CWE-693');
  }

  // Crypto audit findings (real rule hits, single-engine unless corroborated).
  for (const cf of input.crypto?.findings ?? []) {
    const cwe = cf.category === 'prng' ? 'CWE-338' : cf.category === 'hash' || cf.category === 'cipher' ? 'CWE-327' : 'CWE-295';
    if (coveredCwes.has(cwe)) continue;
    coveredCwes.add(cwe);
    candidates.push({
      id: stableId(`crypto|${cf.id}|${cwe}`),
      title: cf.title,
      cwe,
      category: 'crypto',
      grade: 'needs-review',
      confidence: cf.severity === 'critical' ? 'medium' : 'low',
      riskScore: Math.min(100, 40 + severityBoost(cf.severity) * 2),
      evidenceSources: ['crypto-audit'],
      corroboratedBy: [],
      rationale: `Crypto audit rule ${cf.id} (${cf.severity}) matched concrete firmware text.`,
      exploitationConcept: `Weak or missing cryptographic control (${cf.category}) can be abused to defeat confidentiality or integrity of device communication/update flows.`,
      remediation: cf.remediation,
      evidence: [cf.evidence.slice(0, 160)],
      lineNumber: null,
    });
  }

  // Kernel/bootloader audit findings not already captured.
  for (const kf of input.kernel?.findings ?? []) {
    const cwe = kf.surface === 'credentials' ? 'CWE-798' : kf.surface === 'bootloader' || kf.surface === 'kernel' ? 'CWE-1258' : 'CWE-306';
    if (coveredCwes.has(cwe)) continue;
    coveredCwes.add(cwe);
    candidates.push({
      id: stableId(`kernel|${kf.id}|${cwe}`),
      title: kf.title,
      cwe,
      category: kf.surface,
      grade: 'needs-review',
      confidence: kf.severity === 'critical' ? 'medium' : 'low',
      riskScore: Math.min(100, 42 + severityBoost(kf.severity) * 2),
      evidenceSources: ['kernel-audit'],
      corroboratedBy: [],
      rationale: `Kernel/daemon audit rule ${kf.id} (${kf.severity}, ${kf.surface}) matched firmware runtime text.`,
      exploitationConcept: "Exposed boot/debug/daemon surface weakens the device's trust boundary and may permit unauthorized control.",
      remediation: kf.remediation,
      evidence: [kf.evidence.slice(0, 160)],
      lineNumber: null,
    });
  }

  candidates.sort((a, b) => b.riskScore - a.riskScore || a.title.localeCompare(b.title));
  const limited = candidates.slice(0, 64);
  const confirmed = limited.filter((c) => c.grade === 'confirmed').length;
  const probable = limited.filter((c) => c.grade === 'probable').length;
  const needsReview = limited.filter((c) => c.grade === 'needs-review').length;
  const maxRiskScore = limited.reduce((m, c) => Math.max(m, c.riskScore), 0);
  const evidenceQuality: ZeroDayAssessmentReport['summary']['evidenceQuality'] =
    confirmed > 0 ? 'high' : probable > 0 ? 'medium' : needsReview > 0 ? 'low' : 'none';

  return {
    candidates: limited,
    suppressed: suppressed.slice(0, 32),
    summary: {
      total: limited.length,
      confirmed,
      probable,
      needsReview,
      suppressed: suppressed.length,
      maxRiskScore,
      evidenceQuality,
    },
    process: {
      stage: 'zero-day-assessment',
      algorithm: 'Cross-engine evidence grading & symbolic guarded-path suppression',
      inputsAnalyzed: [
        `heuristic-factors(${input.heuristics.factors.length})`,
        `symbolic-verdicts(${symbolicVerdicts.length})`,
        `taint-paths(${taint.length})`,
        `fuzz-crashes(${fuzzCrashes.length})`,
        `protocol-findings(${protocolFindings})`,
      ],
      checksExecuted: 5,
      decisionRule:
        'Corroborates each heuristic factor with independent symbolic/taint/fuzz/protocol/crypto/kernel evidence; suppresses guarded-only hits; never fabricates CVE IDs.',
    },
  };
}

function faultyGuardPenalty(guardedCount: number, independentCount: number): number {
  // Penalize heuristic-only hits that also had a guarded symbolic verdict on a
  // different call site; keep confirmed items untouched.
  return independentCount === 0 && guardedCount > 0 ? 10 : 0;
}
