'use client';
import { dedupeInflight, MemoryLRU } from './cacheMemory';
import { apiFetch } from './auth';

const dynamicCatalogCache = new MemoryLRU<DynamicCatalogResponse>({
  name: 'dynamic-attacks',
  maxEntries: 32,
  maxBytes: 512 * 1024,
  defaultTtlMs: 15_000,
});

export type DynamicCatalogVector = {
  id: string;
  name: string;
  source: 'dynamic-device' | 'dynamic-firmware' | 'dynamic-finding' | 'dynamic-baseline';
  targetId: string | null;
  targetName: string;
  arch: 'arm' | 'aarch64' | 'mipsel';
  severity: 'critical' | 'high' | 'medium';
  cvss: number;
  cwe: string;
  cvePrecedent: string;
  category: 'memory' | 'boot-ota' | 'wireless-proto' | 'auth-crypto' | 'web-ipc';
  zeroDayClass: boolean;
  emb3d: string;
  rationale: string;
  remediationSteps: string[];
};

export type DynamicCatalogResponse = {
  generatedAt: string;
  inventory: { devices: number; firmware: number; findings: number };
  vectors: DynamicCatalogVector[];
};

export type DynamicRunResult = {
  runId: string;
  executedAt: string;
  mode: 'dynamic-backend-worker';
  summary: { totalExecuted: number; vulnerableCount: number; maxCvss: number };
  results: {
    vectorId: string;
    name: string;
    verdict: 'vulnerable' | 'guarded' | 'anomaly-detected';
    severity: 'critical' | 'high' | 'medium';
    cvss: number;
    cwe: string;
    cvePrecedent: string;
    empiricalSteps: string[];
    remediation: string[];
    cveVerification: {
      cveId: string;
      cwe: string;
      matchKind: 'sbom-direct' | 'cwe-precedent';
      confirmedZeroDay: boolean;
      cvss: number;
      title: string;
      summary: string;
      exploitationMechanics: string;
      remediation: string;
      existsOnInternet?: boolean | null;
      verificationSource?: string;
      publishedScore?: number | null;
      publishedVector?: string | null;
    }[];
  }[];
};

/**
 * Fetches live target-tailored attack vectors synthesized dynamically from
 * registered org devices, firmware binaries, and findings.
 */
export async function fetchDynamicAttackCatalog(
  opts: { deviceId?: string; firmwareId?: string; forceRefresh?: boolean } = {},
): Promise<DynamicCatalogResponse | null> {
  const qs = new URLSearchParams();
  if (opts.deviceId) qs.set('deviceId', opts.deviceId);
  if (opts.firmwareId) qs.set('firmwareId', opts.firmwareId);
  const path = `/v1/ops/attacks/dynamic-catalog${qs.toString() ? `?${qs.toString()}` : ''}`;

  if (!opts.forceRefresh) {
    const hit = dynamicCatalogCache.get(path);
    if (hit) return hit;
  }

  return dedupeInflight(`dyn-cat:${path}`, async () => {
    try {
      const r = await apiFetch(path);
      if (!r.ok) return null;
      const data = (await r.json()) as DynamicCatalogResponse;
      dynamicCatalogCache.set(path, data);
      return data;
    } catch {
      return null;
    }
  });
}

/**
 * Executes dynamic backend worker fuzzing, endpoint hardening checks, and
 * online CVE verification for target-tailored attack vectors.
 */
export async function runDynamicAttackBatch(payload: {
  deviceId?: string;
  firmwareId?: string;
  vectorIds?: string[];
  openPorts?: number[];
  tlsVersion?: string;
  secureBootEnabled?: boolean;
  protocol?: 'mqtt' | 'ble' | 'modbus';
}): Promise<DynamicRunResult> {
  const r = await apiFetch('/v1/ops/attacks/dynamic-run', {
    method: 'POST',
    body: JSON.stringify(payload),
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) {
    throw new Error((j as { error?: string }).error ?? `Dynamic attack run failed (HTTP ${r.status})`);
  }
  return j as DynamicRunResult;
}
