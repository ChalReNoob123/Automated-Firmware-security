// Real-time ML firmware vulnerability detector.
// Executes the trained scikit-learn dual-head ensemble (StandardScaler +
// LogisticRegression + 2-hidden-layer ReLU MLP + per-CWE category heads)
// exported in firmwareVulnModelData.ts with zero Python runtime dependency.

import { FIRMWARE_VULN_MODEL } from '../models/firmwareVulnModelData.js';
import type { ElfHardening, EntropySummary } from './binary.js';
import type { ProcessMetadata } from './zeroDayHeuristic.js';

export type MlCategoryScore = {
  category: string;
  probability: number; // 0..1
  flagged: boolean;
};

export type MlFeatureAttribution = {
  feature: string;
  value: number;
  zScore: number;
  contribution: number; // signed contribution to logistic log-odds
  direction: 'risk' | 'mitigation';
};

export type MlVulnerabilityReport = {
  modelId: string;
  version: string;
  latencyMs: number;
  riskScore: number; // 0..100 calibrated ensemble score
  probability: number; // 0..1
  logisticProbability: number;
  mlpProbability: number;
  confidence: number; // 0..1 agreement between linear and neural heads
  riskTier: 'critical' | 'high' | 'medium' | 'low';
  predictedVulnerable: boolean;
  categories: MlCategoryScore[];
  attributions: MlFeatureAttribution[];
  features: Record<string, number>;
  modelMetrics: {
    rocAuc: number;
    f1: number;
    precision: number;
    recall: number;
    accuracy: number;
    sampleCount: number;
    cvFolds: number;
    brierScore: number;
    confusionMatrix: readonly (readonly number[])[];
  };
  provenance: string;
  process: ProcessMetadata;
};

export type MlScanInput = {
  text?: string;
  binary?: Uint8Array;
  hardening?: ElfHardening | null;
  entropy?: EntropySummary | null;
  sanitizedTaintRatio?: number;
};

const MAX_BYTES = 256 * 1024;
const MAX_TEXT = 200_000;

function sigmoid(x: number): number {
  const clamped = Math.max(-40, Math.min(40, x));
  return 1 / (1 + Math.exp(-clamped));
}

function clamp01(v: number): number {
  if (!Number.isFinite(v)) return 0;
  return Math.max(0, Math.min(1, v));
}

function countOccurrences(text: string, re: RegExp): number {
  const m = text.match(re);
  return m ? m.length : 0;
}

function saturate(count: number, scale = 3): number {
  if (count <= 0) return 0;
  return clamp01(1 - Math.exp(-count / scale));
}

function computeByteEntropy(bytes: Uint8Array): { mean: number; max: number; highRatio: number; printableRatio: number } {
  if (bytes.length === 0) return { mean: 0.5, max: 0.5, highRatio: 0, printableRatio: 0.5 };
  const limit = Math.min(bytes.length, MAX_BYTES);
  let printable = 0;
  for (let i = 0; i < limit; i++) {
    const b = bytes[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d) printable++;
  }
  const winSize = Math.min(1024, Math.max(64, Math.floor(limit / 8)));
  let sumH = 0;
  let maxH = 0;
  let highCount = 0;
  let windows = 0;
  const freq = new Uint32Array(256);

  for (let off = 0; off < limit; off += winSize) {
    const end = Math.min(limit, off + winSize);
    const len = end - off;
    if (len < 16) continue;
    freq.fill(0);
    for (let i = off; i < end; i++) freq[bytes[i]]++;
    let h = 0;
    for (let b = 0; b < 256; b++) {
      const c = freq[b];
      if (c === 0) continue;
      const p = c / len;
      h -= p * Math.log2(p);
    }
    sumH += h;
    if (h > maxH) maxH = h;
    if (h > 7.2) highCount++;
    windows++;
  }

  const meanH = windows > 0 ? sumH / windows : 4;
  return {
    mean: clamp01(meanH / 8),
    max: clamp01(maxH / 8),
    highRatio: windows > 0 ? highCount / windows : 0,
    printableRatio: clamp01(printable / limit),
  };
}

/**
 * Extracts the exact 24 normalized numeric features consumed by FIRMWARE_VULN_MODEL.
 */
export function extractMlFeatures(input: MlScanInput): number[] {
  const rawText = (input.text ?? '').slice(0, MAX_TEXT);
  const rawBytes = input.binary;
  const lower = rawText.toLowerCase();

  const maxWinH =
    input.entropy && input.entropy.regions.length > 0
      ? Math.max(...input.entropy.regions.map((w) => w.entropy))
      : input.entropy?.overallEntropy ?? 0;
  const byteStats = input.entropy
    ? {
        mean: clamp01(input.entropy.overallEntropy / 8),
        max: clamp01(maxWinH / 8),
        highRatio:
          input.entropy.windowsScanned > 0
            ? clamp01(input.entropy.highEntropyRegions / input.entropy.windowsScanned)
            : 0,
        printableRatio: rawBytes ? computeByteEntropy(rawBytes).printableRatio : 0.65,
      }
    : rawBytes && rawBytes.length > 0
      ? computeByteEntropy(rawBytes)
      : computeByteEntropy(new TextEncoder().encode(rawText));

  const unsafeMem = countOccurrences(lower, /\b(?:gets|strcpy|strcat|sprintf|vsprintf|alloca)\s*\(|\b[fs]?scanf\s*\([^;\n]{0,80}%s/g);
  const safeMem = countOccurrences(lower, /\b(?:strncpy|strncat|snprintf|vsnprintf|fgets|strlcpy|strlcat|memcpy_s)\s*\(/g);
  const cmdExec = countOccurrences(lower, /\b(?:system|popen|execl|execlp|child_process\.exec|eval)\s*\(/g);
  const cmdSafe = countOccurrences(lower, /\b(?:execve|execvp|spawnfile|execfile)\s*\(|shell\s*:\s*false/g);
  const fmtRisk = countOccurrences(lower, /\b(?:printf|fprintf|syslog)\s*\(\s*[a-z_][a-z0-9_]*\s*\)/g);
  const deserRisk = countOccurrences(lower, /\b(?:pickle\.loads|pickle\.load|unserialize|yaml\.load)\s*\(|xml_parse_noent|<!entity\b/g);
  const safeDeser = countOccurrences(lower, /\b(?:safeloader|csafaloader|json\.loads|json\.parse)\b/g);
  const toctouChecks = countOccurrences(lower, /\b(?:access|lstat|stat|os\.path\.exists|file_exists)\s*\(/g);
  const toctouUses = countOccurrences(lower, /\b(?:fopen|open|unlink|chmod|rename)\s*\(/g);
  const toctouRisk = toctouChecks > 0 && toctouUses > 0 ? saturate(Math.min(toctouChecks, toctouUses), 2) : 0;
  const pathTrav = countOccurrences(lower, /\.\.\/|\.\.\\|%2e%2e|tar\s+-x|unzip\s+|cgi-bin/g);
  const credHits = countOccurrences(lower, /(?:password|passwd|api[_-]?key|jwt[_-]?secret|private[_-]?key)\s*[:=]\s*["'][^"']{4,}["']/g);
  const weakPrng = countOccurrences(lower, /\b(?:rand|srand|mt_rand|math\.random)\s*\(/g);
  const weakCrypto = countOccurrences(lower, /\b(?:md5|sha1|sha-1|rc4|des-cbc|aes-[0-9]+-ecb|ecb_encrypt|static[_-]?iv)\b/g);
  const strongCrypto = countOccurrences(lower, /\b(?:aes-[0-9]+-gcm|aes_gcm|chacha20|poly1305|ed25519|ecdsa|sha256|sha-256|hkdf|getrandom|crypto\.randombytes|tpm2)\b/g);
  const debugExposed = countOccurrences(lower, /\b(?:telnetd|dropbear.*-b|uart0|root_shell|console=tty|jtag_unlock|swd_open|debug_enable\s*=\s*1)\b/g);
  const intOverflow = countOccurrences(lower, /\b(?:malloc|calloc|realloc)\s*\([^)]*\*[^)]*\)|atoi\s*\(/g);

  const hard = input.hardening;
  const nx = hard ? (hard.nxStack === true ? 1 : hard.nxStack === false ? 0 : 0.5) : 0.5;
  const pie = hard ? (hard.pie ? 1 : 0) : 0.5;
  const canary = /\b__stack_chk_fail\b/.test(lower) ? 1 : hard ? 0.25 : 0.5;
  const relro = hard ? (hard.relro ? 1 : 0) : 0.5;

  const totalUnsafe = unsafeMem + cmdExec + fmtRisk + deserRisk + intOverflow;
  const totalSafe = safeMem + cmdSafe + safeDeser;
  const inferredSanRatio =
    typeof input.sanitizedTaintRatio === 'number'
      ? clamp01(input.sanitizedTaintRatio)
      : totalUnsafe + totalSafe === 0
        ? 0.65
        : clamp01(totalSafe / (totalUnsafe + totalSafe));

  return [
    byteStats.mean,
    byteStats.max,
    byteStats.highRatio,
    byteStats.printableRatio,
    saturate(unsafeMem, 2),
    saturate(safeMem, 2),
    saturate(cmdExec, 2),
    saturate(cmdSafe, 2),
    saturate(fmtRisk, 2),
    saturate(deserRisk, 2),
    saturate(safeDeser, 2),
    toctouRisk,
    saturate(pathTrav, 2),
    saturate(credHits, 2),
    saturate(weakPrng, 2),
    saturate(weakCrypto, 2),
    saturate(strongCrypto, 2),
    saturate(debugExposed, 2),
    saturate(intOverflow, 2),
    nx,
    pie,
    canary,
    relro,
    inferredSanRatio,
  ];
}

function forwardMlp(z: number[]): number {
  let act = z;
  for (const layer of FIRMWARE_VULN_MODEL.mlp.layers) {
    const out = new Array<number>(layer.weights.length);
    for (let o = 0; o < layer.weights.length; o++) {
      const wRow = layer.weights[o];
      let sum = layer.biases[o];
      for (let i = 0; i < wRow.length; i++) {
        sum += wRow[i] * act[i];
      }
      out[o] = layer.activation === 'relu' ? (sum > 0 ? sum : 0) : sigmoid(sum);
    }
    act = out;
  }
  return act[0] ?? 0;
}

/**
 * Runs real-time dual-head ML vulnerability scoring in pure TypeScript (< 1ms).
 */
export function predictFirmwareVulnerability(input: MlScanInput): MlVulnerabilityReport {
  const t0 = performance.now();
  const rawVec = extractMlFeatures(input);
  const { mean, scale } = FIRMWARE_VULN_MODEL.scaler;
  const z = rawVec.map((v, i) => (v - mean[i]) / (scale[i] || 1));

  // Head 1: Logistic Regression
  let logit = FIRMWARE_VULN_MODEL.logistic.bias;
  const attributions: MlFeatureAttribution[] = [];
  for (let i = 0; i < z.length; i++) {
    const contrib = FIRMWARE_VULN_MODEL.logistic.weights[i] * z[i];
    logit += contrib;
    attributions.push({
      feature: FIRMWARE_VULN_MODEL.featureNames[i],
      value: Math.round(rawVec[i] * 1000) / 1000,
      zScore: Math.round(z[i] * 100) / 100,
      contribution: Math.round(contrib * 1000) / 1000,
      direction: contrib >= 0 ? 'risk' : 'mitigation',
    });
  }
  const lrProb = sigmoid(logit);

  // Head 2: ReLU MLP neural classifier
  const mlpProb = forwardMlp(z);

  // Ensemble blend
  const ensProb = clamp01(
    FIRMWARE_VULN_MODEL.ensembleWeights.logistic * lrProb +
      FIRMWARE_VULN_MODEL.ensembleWeights.mlp * mlpProb,
  );
  const agreement = clamp01(1 - Math.abs(lrProb - mlpProb));
  const riskScore = Math.round(ensProb * 1000) / 10;
  const riskTier: MlVulnerabilityReport['riskTier'] =
    ensProb >= 0.8 ? 'critical' : ensProb >= 0.55 ? 'high' : ensProb >= 0.3 ? 'medium' : 'low';

  // Per-CWE category probabilities
  const categories: MlCategoryScore[] = FIRMWARE_VULN_MODEL.categories.map((cat) => {
    const head = FIRMWARE_VULN_MODEL.categoryHeads[cat as keyof typeof FIRMWARE_VULN_MODEL.categoryHeads];
    let catLogit = head.bias;
    for (let i = 0; i < z.length; i++) catLogit += head.weights[i] * z[i];
    const p = sigmoid(catLogit);
    return {
      category: cat,
      probability: Math.round(p * 1000) / 1000,
      flagged: p >= 0.5,
    };
  });
  categories.sort((a, b) => b.probability - a.probability);

  // Sort attributions by magnitude
  attributions.sort((a, b) => Math.abs(b.contribution) - Math.abs(a.contribution));

  const features: Record<string, number> = {};
  FIRMWARE_VULN_MODEL.featureNames.forEach((name, i) => {
    features[name] = Math.round(rawVec[i] * 1000) / 1000;
  });

  const latencyMs = Math.round((performance.now() - t0) * 100) / 100;

  return {
    modelId: FIRMWARE_VULN_MODEL.modelId,
    version: FIRMWARE_VULN_MODEL.version,
    latencyMs,
    riskScore,
    probability: Math.round(ensProb * 10000) / 10000,
    logisticProbability: Math.round(lrProb * 10000) / 10000,
    mlpProbability: Math.round(mlpProb * 10000) / 10000,
    confidence: Math.round(agreement * 1000) / 1000,
    riskTier,
    predictedVulnerable: ensProb >= 0.5,
    categories,
    attributions: attributions.slice(0, 10),
    features,
    modelMetrics: {
      rocAuc: FIRMWARE_VULN_MODEL.metrics.rocAuc,
      f1: FIRMWARE_VULN_MODEL.metrics.f1,
      precision: FIRMWARE_VULN_MODEL.metrics.precision,
      recall: FIRMWARE_VULN_MODEL.metrics.recall,
      accuracy: FIRMWARE_VULN_MODEL.metrics.accuracy,
      sampleCount: FIRMWARE_VULN_MODEL.metrics.sampleCount,
      cvFolds: FIRMWARE_VULN_MODEL.metrics.cvFolds,
      brierScore: FIRMWARE_VULN_MODEL.metrics.brierScore,
      confusionMatrix: FIRMWARE_VULN_MODEL.metrics.confusionMatrix,
    },
    provenance: FIRMWARE_VULN_MODEL.provenance,
    process: {
      stage: 'ml-vuln-detector',
      algorithm: FIRMWARE_VULN_MODEL.architecture,
      inputsAnalyzed: [
        `text(${input.text?.length ?? 0} chars)`,
        `binary(${input.binary?.length ?? 0} bytes)`,
        `features(24 dims)`,
      ],
      checksExecuted: 2 + FIRMWARE_VULN_MODEL.categories.length,
      decisionRule: 'Ensemble probability >= 0.50 classifies vulnerable; tiers: low <0.30, medium <0.55, high <0.80, critical >=0.80.',
    },
  };
}

export function getMlModelCard() {
  return {
    modelId: FIRMWARE_VULN_MODEL.modelId,
    version: FIRMWARE_VULN_MODEL.version,
    trainedAt: FIRMWARE_VULN_MODEL.trainedAt,
    architecture: FIRMWARE_VULN_MODEL.architecture,
    provenance: FIRMWARE_VULN_MODEL.provenance,
    featureNames: FIRMWARE_VULN_MODEL.featureNames,
    categories: FIRMWARE_VULN_MODEL.categories,
    featureImportance: FIRMWARE_VULN_MODEL.featureImportance,
    metrics: FIRMWARE_VULN_MODEL.metrics,
  };
}
