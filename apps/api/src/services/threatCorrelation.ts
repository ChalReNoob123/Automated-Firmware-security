import type {
  CryptoAuditReport,
  KernelAuditReport,
  ScoredFinding,
  SymbolicAnalysisResult,
} from '@sentinelforge/workers';

export type ExecutiveThreatSummary = {
  overallRiskScore: number; // 0..100 calibrated composite
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  confirmedFindings: number;
  exploitableSymbolicPaths: number;
  suppressedFalsePositives: number;
  cryptoPostureScore: number;
  kernelHardeningScore: number;
  topActions: string[];
};

/**
 * Calibrates cross-engine firmware verdicts using symbolic feasibility,
 * cryptographic posture, kernel hardening, and multi-engine consensus.
 */
export function calibrateFirmwareThreatSummary(input: {
  consensus: ScoredFinding[];
  symbolic?: SymbolicAnalysisResult | null;
  crypto?: CryptoAuditReport | null;
  kernel?: KernelAuditReport | null;
}): ExecutiveThreatSummary {
  const confirmedFindings = input.consensus.filter((f) => f.confidence === 'Confirmed').length;
  const exploitableSymbolicPaths = input.symbolic?.exploitableCount ?? 0;
  const suppressedFalsePositives = input.symbolic?.guardedCount ?? 0;
  const cryptoPostureScore = input.crypto?.postureScore ?? 100;
  const kernelHardeningScore = input.kernel?.hardeningScore ?? 100;

  // Weighted fusion: real confirmed & symbolic-feasible findings drive risk up;
  // strong crypto and kernel hardening dampen composite exposure.
  const consensusRisk = Math.min(45, confirmedFindings * 18 + input.consensus.length * 4);
  const symbolicRisk = Math.min(25, exploitableSymbolicPaths * 10 - suppressedFalsePositives * 2);
  const cryptoRisk = Math.round(((100 - cryptoPostureScore) / 100) * 18);
  const kernelRisk = Math.round(((100 - kernelHardeningScore) / 100) * 17);

  const overallRiskScore = Math.max(0, Math.min(100, consensusRisk + Math.max(0, symbolicRisk) + cryptoRisk + kernelRisk));
  const grade: ExecutiveThreatSummary['grade'] =
    overallRiskScore <= 10
      ? 'A+'
      : overallRiskScore <= 22
        ? 'A'
        : overallRiskScore <= 42
          ? 'B'
          : overallRiskScore <= 64
            ? 'C'
            : overallRiskScore <= 82
              ? 'D'
              : 'F';

  const topActions: string[] = [];
  if (confirmedFindings > 0) {
    topActions.push(`Triage ${confirmedFindings} multi-engine confirmed finding(s) in priority order.`);
  }
  if (exploitableSymbolicPaths > 0) {
    topActions.push(`Patch ${exploitableSymbolicPaths} symbolically feasible unbounded copy/overflow sink(s).`);
  }
  for (const r of input.crypto?.recommendations.slice(0, 2) ?? []) topActions.push(r);
  for (const r of input.kernel?.recommendations.slice(0, 2) ?? []) topActions.push(r);
  if (topActions.length === 0) {
    topActions.push('Maintain signed OTA cadence, hardware Root-of-Trust attestation, and 24/7 SIEM verification.');
  }

  return {
    overallRiskScore,
    grade,
    confirmedFindings,
    exploitableSymbolicPaths,
    suppressedFalsePositives,
    cryptoPostureScore,
    kernelHardeningScore,
    topActions: topActions.slice(0, 6),
  };
}
