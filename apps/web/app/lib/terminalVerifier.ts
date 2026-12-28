// Terminal Provenance & Integrity Verifier.
//
// Evaluates Attack Simulator terminal runs honestly so operators can always
// tell whether an output came from:
//   - a local synthetic fixture model ('fixture-simulation' — NOT a live exploit), or
//   - a backend @sentinelforge/workers analysis engine run on attested inputs
//     ('engine-corroborated'), optionally cross-checked against NVD/CIRCL online.
//
// Never claims a simulated fixture is a real weaponized exploit or a confirmed
// hardware zero-day. Generates a tamper-evident receipt digest over the exact
// transcript and metadata.

export type TerminalProvenance = 'engine-corroborated' | 'fixture-simulation' | 'unverified';
export type FalsePositiveRisk = 'low' | 'moderate' | 'high';

export type TerminalVerificationInput = {
  mode: 'sandboxed-fixture' | 'attested-twin' | 'dynamic-worker';
  targetId: string | null;
  sessionId: string | null;
  scenarioIds: string[];
  transcriptLines: string[];
  cveVerifiedOnlineCount: number;
  zeroDayCandidatesCount: number;
  corroboratedEngineCount: number;
};

export type TerminalVerificationReceipt = {
  provenance: TerminalProvenance;
  isLiveExploit: false;
  label: string;
  falsePositiveRisk: FalsePositiveRisk;
  corroboratedChecks: number;
  cveVerifiedOnlineCount: number;
  zeroDayCandidatesCount: number;
  digestAlgorithm: 'SHA-256' | 'FNV1A-64';
  digestHex: string;
  verifiedAt: string;
  summary: string;
};

function fnv1aHex(str: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x050c5d1f;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 ^= ch;
    h1 = Math.imul(h1, 0x01000193);
    h2 ^= ch ^ (i & 0xff);
    h2 = Math.imul(h2, 0x01000193);
  }
  return ((h1 >>> 0).toString(16).padStart(8, '0') + (h2 >>> 0).toString(16).padStart(8, '0')).toUpperCase();
}

async function computeDigest(payload: string): Promise<{ algorithm: 'SHA-256' | 'FNV1A-64'; hex: string }> {
  try {
    if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
      const data = new TextEncoder().encode(payload);
      const buf = await globalThis.crypto.subtle.digest('SHA-256', data);
      const hex = Array.from(new Uint8Array(buf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .toUpperCase();
      return { algorithm: 'SHA-256', hex };
    }
  } catch {
    /* non-secure context fallback */
  }
  return { algorithm: 'FNV1A-64', hex: fnv1aHex(payload) };
}

export function evaluateTerminalProvenanceSync(input: TerminalVerificationInput): Omit<TerminalVerificationReceipt, 'digestAlgorithm' | 'digestHex' | 'verifiedAt'> {
  const hasRealBackendEngine =
    (input.mode === 'dynamic-worker' || input.mode === 'attested-twin') &&
    (input.corroboratedEngineCount > 0 || Boolean(input.sessionId));
  const cveOnline = Math.max(0, input.cveVerifiedOnlineCount);
  const corroboratedChecks = Math.max(0, input.corroboratedEngineCount) + cveOnline;

  if (hasRealBackendEngine) {
    const risk: FalsePositiveRisk =
      corroboratedChecks >= 2 && input.zeroDayCandidatesCount === 0
        ? 'low'
        : corroboratedChecks >= 1
          ? 'moderate'
          : 'high';
    return {
      provenance: 'engine-corroborated',
      isLiveExploit: false,
      label: 'BACKEND ENGINE CORROBORATED (NON-DESTRUCTIVE)',
      falsePositiveRisk: risk,
      corroboratedChecks,
      cveVerifiedOnlineCount: cveOnline,
      zeroDayCandidatesCount: Math.max(0, input.zeroDayCandidatesCount),
      summary:
        `Executed real @sentinelforge/workers analysis engine checks (${corroboratedChecks} corroborated signal(s), ${cveOnline} online CVE lookup(s)). ` +
        `No weaponized live exploit packets were transmitted.` +
        (input.zeroDayCandidatesCount > 0
          ? ` ${input.zeroDayCandidatesCount} novel zero-day class candidate(s) remain UNCONFIRMED until independent reproduction.`
          : ''),
    };
  }

  if (input.scenarioIds.length > 0 && input.transcriptLines.length > 0) {
    return {
      provenance: 'fixture-simulation',
      isLiveExploit: false,
      label: 'SYNTHETIC FIXTURE SIMULATION (NOT A LIVE EXPLOIT)',
      falsePositiveRisk: 'high',
      corroboratedChecks: cveOnline,
      cveVerifiedOnlineCount: cveOnline,
      zeroDayCandidatesCount: Math.max(0, input.zeroDayCandidatesCount),
      summary:
        `Outputs came from ${input.scenarioIds.length} deterministic internal fixture scenario(s) (internal://fixture/...). ` +
        `This verifies remediation playbooks and terminal workflow — it is NOT a live exploit against physical hardware. ` +
        `Bind an attested device/firmware and run Dynamic Worker Batch for real engine corroboration.`,
    };
  }

  return {
    provenance: 'unverified',
    isLiveExploit: false,
    label: 'UNVERIFIED / EMPTY TRANSCRIPT',
    falsePositiveRisk: 'high',
    corroboratedChecks: 0,
    cveVerifiedOnlineCount: 0,
    zeroDayCandidatesCount: 0,
    summary: 'No terminal scenario output has been recorded yet. Run a fixture campaign or attested dynamic worker check to generate a receipt.',
  };
}

export async function buildTerminalReceipt(
  input: TerminalVerificationInput,
): Promise<TerminalVerificationReceipt> {
  const base = evaluateTerminalProvenanceSync(input);
  const canonical = JSON.stringify({
    provenance: base.provenance,
    mode: input.mode,
    targetId: input.targetId ?? 'none',
    sessionId: input.sessionId ?? 'none',
    scenarioIds: [...input.scenarioIds].sort(),
    transcriptLines: input.transcriptLines,
    corroboratedChecks: base.corroboratedChecks,
  });
  const digest = await computeDigest(canonical);
  return {
    ...base,
    digestAlgorithm: digest.algorithm,
    digestHex: digest.hex,
    verifiedAt: new Date().toISOString(),
  };
}
