'use client';
import { apiFetch } from './auth';
import { dedupeInflight, MemoryLRU } from './cacheMemory';

export type DynamicAdvisorRecommendation = {
  id: string;
  priority: 'critical' | 'high' | 'medium' | 'info';
  title: string;
  detail: string;
  actionLabel: string;
  actionHref: string;
};

export type DynamicAdvisorSnapshot = {
  generatedAt: string;
  readinessScore: number;
  grade: 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';
  telemetry: {
    devicesCount: number;
    firmwareCount: number;
    findingsTotal: number;
    confirmedCritical: number;
    unmappedDevices: number;
    siemChainIntact: boolean;
  };
  recommendations: DynamicAdvisorRecommendation[];
};

const advisorCache = new MemoryLRU<DynamicAdvisorSnapshot>({
  name: 'posture-advisor',
  maxEntries: 16,
  maxBytes: 256 * 1024,
  defaultTtlMs: 20_000,
});

/**
 * Fetches live PostgreSQL-backed readiness grades and dynamic remediation advice
 * for the signed-in organization, coalescing concurrent mounts with MemoryLRU.
 */
export async function fetchDynamicPostureAdvisor(forceRefresh = false): Promise<DynamicAdvisorSnapshot | null> {
  const key = 'org:live-posture-advisor';
  if (!forceRefresh) {
    const hit = advisorCache.get(key);
    if (hit) return hit;
  }
  return dedupeInflight(key, async () => {
    try {
      const r = await apiFetch('/v1/ops/posture/live-recommendations');
      if (!r.ok) return null;
      const data = (await r.json()) as DynamicAdvisorSnapshot;
      advisorCache.set(key, data);
      return data;
    } catch {
      return null;
    }
  });
}
