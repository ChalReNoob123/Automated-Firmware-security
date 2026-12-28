import { parseNvd, type CveAdvisory } from '@sentinelforge/workers';

// Live intelligence wiring (all best-effort with honest fallbacks):
// - Multi-source CVE/CVSS verification (NVD 2.0 -> MITRE CVE Services v5 -> CIRCL)
// - NVD 2.0 poller (optional NVD_API_KEY raises the rate limit 5→50 req/30s)
// - LLM narration for Copilot (any OpenAI-compatible endpoint via LLM_API_URL/KEY)

type FeedStatus = { lastPollAt: string | null; lastCount: number; lastError: string | null; source: string };
const status: FeedStatus = { lastPollAt: null, lastCount: 0, lastError: null, source: 'not-polled' };

export function feedStatus(): FeedStatus {
  return { ...status };
}

export type CveInternetCheck = {
  cveId: string;
  existsOnInternet: boolean | null; // true = confirmed online, false = not found in registries, null = offline/unreachable
  source: 'nvd-live' | 'mitre-cve-live' | 'circl-live' | 'cache' | 'offline-fallback';
  publishedScore: number | null;
  publishedVector: string | null;
  cwe: string | null;
  officialSummary: string | null;
  publishedAt: string | null;
  checkedAt: string;
  sourcesChecked?: string[];
  cvssVersion?: '4.0' | '3.1' | '3.0' | '2.0' | null;
  offlineReason?: string | null;
};

const CVE_ID_RE = /^CVE-\d{4}-\d{4,7}$/i;
const ALLOWED_CVE_HOSTS = new Set(['services.nvd.nist.gov', 'cveawg.mitre.org', 'cve.circl.lu']);
const MAX_CACHE = 500;
const POSITIVE_TTL_MS = 24 * 60 * 60 * 1000;
const NEGATIVE_TTL_MS = 6 * 60 * 60 * 1000;

const cveCache = new Map<string, { val: CveInternetCheck; expiresAt: number }>();
let testFetchOverride: typeof fetch | null = null;

export function setCveFetchForTest(fn: typeof fetch | null): void {
  testFetchOverride = fn;
}

export function clearCveCacheForTest(): void {
  cveCache.clear();
}

function getLru(cveId: string, now: number): CveInternetCheck | null {
  const hit = cveCache.get(cveId);
  if (!hit) return null;
  if (hit.expiresAt <= now) {
    cveCache.delete(cveId);
    return null;
  }
  // Refresh LRU recency
  cveCache.delete(cveId);
  cveCache.set(cveId, hit);
  return { ...hit.val, source: 'cache' };
}

function setLru(cveId: string, val: CveInternetCheck, ttlMs: number, now: number): void {
  if (cveCache.has(cveId)) {
    cveCache.delete(cveId);
  }
  while (cveCache.size >= MAX_CACHE) {
    const oldest = cveCache.keys().next().value;
    if (oldest === undefined) break;
    cveCache.delete(oldest);
  }
  cveCache.set(cveId, { val, expiresAt: now + ttlMs });
}

async function safeAllowlistedFetch(
  fetchImpl: typeof fetch,
  url: string,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<Response> {
  const parsed = new URL(url);
  if (parsed.protocol !== 'https:' || !ALLOWED_CVE_HOSTS.has(parsed.hostname)) {
    throw new Error(`Disallowed CVE verification host: ${parsed.hostname}`);
  }
  return fetchImpl(parsed.toString(), {
    headers,
    signal: AbortSignal.timeout(timeoutMs),
    redirect: 'error',
  });
}

type MitreMetricEntry = {
  cvssV4_0?: { baseScore?: number; vectorString?: string };
  cvssV3_1?: { baseScore?: number; vectorString?: string };
  cvssV3_0?: { baseScore?: number; vectorString?: string };
  cvssV2_0?: { baseScore?: number; vectorString?: string };
};

type MitreContainer = {
  descriptions?: { lang?: string; value?: string }[];
  problemTypes?: { descriptions?: { cweId?: string; description?: string; lang?: string }[] }[];
  metrics?: MitreMetricEntry[];
};

export async function verifyCveOnline(
  rawCveId: string,
  opts?: { fetchFn?: typeof fetch; bypassVitestGuard?: boolean },
): Promise<CveInternetCheck> {
  const cveId = rawCveId.trim().toUpperCase();
  if (!CVE_ID_RE.test(cveId)) {
    throw new Error('cveId must match CVE-YYYY-NNNN');
  }

  const activeFetch = opts?.fetchFn ?? testFetchOverride ?? fetch;
  const hasTestSeam = Boolean(opts?.fetchFn || testFetchOverride || opts?.bypassVitestGuard);
  if (process.env.VITEST && !hasTestSeam) {
    return {
      cveId,
      existsOnInternet: null,
      source: 'offline-fallback',
      publishedScore: null,
      publishedVector: null,
      cwe: null,
      officialSummary: null,
      publishedAt: null,
      checkedAt: new Date().toISOString(),
      sourcesChecked: [],
      cvssVersion: null,
      offlineReason: 'VITEST offline guard active',
    };
  }

  const now = Date.now();
  const cached = getLru(cveId, now);
  if (cached) return cached;

  const headers: Record<string, string> = { Accept: 'application/json' };
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;

  const sourcesChecked: string[] = [];
  let nvdSawZero = false;
  let mitreSawNotFound = false;
  let circlSawNotFound = false;
  let lastOfflineReason: string | null = null;
  // True if any registry failed, throttled, or gave an unusable answer. Absence
  // is only declared when every registry gave a definitive missing answer.
  let sawTransientError = false;

  // 1. NVD API v2
  try {
    sourcesChecked.push('nvd');
    const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;
    const r = await safeAllowlistedFetch(activeFetch, nvdUrl, headers, 4500);
    if (r.ok) {
      const j = (await r.json()) as {
        totalResults?: number;
        vulnerabilities?: {
          cve?: {
            published?: string;
            descriptions?: { lang: string; value: string }[];
            weaknesses?: { description?: { lang: string; value: string }[] }[];
            metrics?: {
              cvssMetricV40?: { cvssData?: { baseScore?: number; vectorString?: string } }[];
              cvssMetricV31?: { cvssData?: { baseScore?: number; vectorString?: string } }[];
              cvssMetricV30?: { cvssData?: { baseScore?: number; vectorString?: string } }[];
              cvssMetricV2?: { cvssData?: { baseScore?: number; vectorString?: string } }[];
            };
          };
        }[];
      };
      const item = j.vulnerabilities?.[0]?.cve;
      if (item) {
        const m40 = item.metrics?.cvssMetricV40?.[0]?.cvssData;
        const m31 = item.metrics?.cvssMetricV31?.[0]?.cvssData;
        const m30 = item.metrics?.cvssMetricV30?.[0]?.cvssData;
        const m2 = item.metrics?.cvssMetricV2?.[0]?.cvssData;
        const picked = m40 ?? m31 ?? m30 ?? m2;
        const cvssVersion: CveInternetCheck['cvssVersion'] = m40 ? '4.0' : m31 ? '3.1' : m30 ? '3.0' : m2 ? '2.0' : null;
        const cweVal = item.weaknesses?.[0]?.description?.find((d) => /^CWE-/i.test(d.value))?.value ?? null;
        const out: CveInternetCheck = {
          cveId,
          existsOnInternet: true,
          source: 'nvd-live',
          publishedScore: typeof picked?.baseScore === 'number' ? picked.baseScore : null,
          publishedVector: picked?.vectorString ?? null,
          cwe: cweVal,
          officialSummary: item.descriptions?.find((d) => d.lang === 'en')?.value ?? null,
          publishedAt: item.published ?? null,
          checkedAt: new Date().toISOString(),
          sourcesChecked: [...sourcesChecked],
          cvssVersion,
          offlineReason: null,
        };
        setLru(cveId, out, POSITIVE_TTL_MS, now);
        return out;
      }
      if (j.totalResults === 0) nvdSawZero = true;
      else {
        lastOfflineReason = 'NVD returned no usable CVE record';
        sawTransientError = true;
      }
    } else if (r.status === 404) {
      nvdSawZero = true;
    } else {
      lastOfflineReason = `NVD HTTP ${r.status}`;
      sawTransientError = true;
    }
  } catch (err) {
    lastOfflineReason = `NVD unreachable (${(err as Error).message || 'network error'})`;
    sawTransientError = true;
  }

  // 2. CVE.org / MITRE CVE Services v5
  try {
    sourcesChecked.push('mitre-cve');
    const mitreUrl = `https://cveawg.mitre.org/api/cve/${encodeURIComponent(cveId)}`;
    const rm = await safeAllowlistedFetch(activeFetch, mitreUrl, { Accept: 'application/json' }, 3500);
    if (rm.status === 404) {
      mitreSawNotFound = true;
    } else if (rm.ok) {
      const m = (await rm.json()) as {
        cveMetadata?: { state?: string; datePublished?: string };
        containers?: { cna?: MitreContainer; adp?: MitreContainer[] };
      } | null;
      const state = m?.cveMetadata?.state?.toUpperCase();
      if (state === 'REJECTED') {
        mitreSawNotFound = true;
      } else if (m && (state === 'PUBLISHED' || m.containers?.cna)) {
        const containers = [m.containers?.cna, ...(m.containers?.adp ?? [])].filter((c): c is MitreContainer => Boolean(c));
        let score: number | null = null;
        let vector: string | null = null;
        let cvssVersion: CveInternetCheck['cvssVersion'] = null;
        for (const container of containers) {
          for (const metric of container.metrics ?? []) {
            if (metric.cvssV4_0 && score === null) {
              score = typeof metric.cvssV4_0.baseScore === 'number' ? metric.cvssV4_0.baseScore : null;
              vector = metric.cvssV4_0.vectorString ?? null;
              cvssVersion = '4.0';
            } else if (metric.cvssV3_1 && score === null) {
              score = typeof metric.cvssV3_1.baseScore === 'number' ? metric.cvssV3_1.baseScore : null;
              vector = metric.cvssV3_1.vectorString ?? null;
              cvssVersion = '3.1';
            } else if (metric.cvssV3_0 && score === null) {
              score = typeof metric.cvssV3_0.baseScore === 'number' ? metric.cvssV3_0.baseScore : null;
              vector = metric.cvssV3_0.vectorString ?? null;
              cvssVersion = '3.0';
            } else if (metric.cvssV2_0 && score === null) {
              score = typeof metric.cvssV2_0.baseScore === 'number' ? metric.cvssV2_0.baseScore : null;
              vector = metric.cvssV2_0.vectorString ?? null;
              cvssVersion = '2.0';
            }
          }
        }
        let cweVal: string | null = null;
        for (const container of containers) {
          for (const pt of container.problemTypes ?? []) {
            for (const desc of pt.descriptions ?? []) {
              if (desc.cweId && /^CWE-\d+/i.test(desc.cweId)) {
                cweVal = desc.cweId.toUpperCase();
                break;
              }
              const mCwe = desc.description?.match(/\bCWE-\d+\b/i);
              if (mCwe) {
                cweVal = mCwe[0].toUpperCase();
                break;
              }
            }
            if (cweVal) break;
          }
          if (cweVal) break;
        }
        const summary =
          m.containers?.cna?.descriptions?.find((d) => (d.lang ?? '').toLowerCase().startsWith('en'))?.value ??
          m.containers?.cna?.descriptions?.[0]?.value ??
          null;
        const out: CveInternetCheck = {
          cveId,
          existsOnInternet: true,
          source: 'mitre-cve-live',
          publishedScore: score,
          publishedVector: vector,
          cwe: cweVal,
          officialSummary: summary,
          publishedAt: m.cveMetadata?.datePublished ?? null,
          checkedAt: new Date().toISOString(),
          sourcesChecked: [...sourcesChecked],
          cvssVersion,
          offlineReason: null,
        };
        setLru(cveId, out, POSITIVE_TTL_MS, now);
        return out;
      } else {
        lastOfflineReason = 'MITRE CVE returned no usable record';
        sawTransientError = true;
      }
    } else {
      lastOfflineReason = `MITRE CVE HTTP ${rm.status}`;
      sawTransientError = true;
    }
  } catch (err) {
    lastOfflineReason = `MITRE CVE unreachable (${(err as Error).message || 'network error'})`;
    sawTransientError = true;
  }

  // 3. CIRCL CVE API
  try {
    sourcesChecked.push('circl');
    const circlUrl = `https://cve.circl.lu/api/cve/${encodeURIComponent(cveId)}`;
    const r2 = await safeAllowlistedFetch(activeFetch, circlUrl, { Accept: 'application/json' }, 3500);
    if (r2.status === 404) {
      circlSawNotFound = true;
    } else if (r2.ok) {
      const textBody = (await r2.text()).trim();
      if (!textBody || textBody === 'null' || textBody === '{}') {
        circlSawNotFound = true;
      } else {
        const c = JSON.parse(textBody) as {
          cvss?: number;
          cvss3?: number;
          cvssVector?: string;
          summary?: string;
          cwe?: string;
          Published?: string;
        } | null;
        if (c && (c.summary || c.cvss || c.cvss3)) {
          const parsedScore = Number(c.cvss3 ?? c.cvss);
          const out: CveInternetCheck = {
            cveId,
            existsOnInternet: true,
            source: 'circl-live',
            publishedScore: Number.isFinite(parsedScore) && parsedScore > 0 ? parsedScore : null,
            publishedVector: c.cvssVector ?? null,
            cwe: c.cwe ?? null,
            officialSummary: c.summary ?? null,
            publishedAt: c.Published ?? null,
            checkedAt: new Date().toISOString(),
            sourcesChecked: [...sourcesChecked],
            cvssVersion: c.cvss3 != null ? '3.1' : c.cvss != null ? '2.0' : null,
            offlineReason: null,
          };
          setLru(cveId, out, POSITIVE_TTL_MS, now);
          return out;
        }
        lastOfflineReason = 'CIRCL returned no usable CVE record';
        sawTransientError = true;
      }
    } else {
      lastOfflineReason = `CIRCL HTTP ${r2.status}`;
      sawTransientError = true;
    }
  } catch (err) {
    lastOfflineReason = `CIRCL unreachable (${(err as Error).message || 'network error'})`;
    sawTransientError = true;
  }

  // Any unreachable or malformed registry makes "not found" unprovable.
  if (sawTransientError) {
    return {
      cveId,
      existsOnInternet: null,
      source: 'offline-fallback',
      publishedScore: null,
      publishedVector: null,
      cwe: null,
      officialSummary: null,
      publishedAt: null,
      checkedAt: new Date().toISOString(),
      sourcesChecked: [...sourcesChecked],
      cvssVersion: null,
      offlineReason: lastOfflineReason ?? 'One or more CVE registries did not return a definitive answer',
    };
  }

  if (nvdSawZero || mitreSawNotFound || circlSawNotFound) {
    const confirmedSource: CveInternetCheck['source'] = nvdSawZero
      ? 'nvd-live'
      : mitreSawNotFound
        ? 'mitre-cve-live'
        : 'circl-live';
    const notFound: CveInternetCheck = {
      cveId,
      existsOnInternet: false,
      source: confirmedSource,
      publishedScore: null,
      publishedVector: null,
      cwe: null,
      officialSummary: null,
      publishedAt: null,
      checkedAt: new Date().toISOString(),
      sourcesChecked: [...sourcesChecked],
      cvssVersion: null,
      offlineReason: null,
    };
    setLru(cveId, notFound, NEGATIVE_TTL_MS, now);
    return notFound;
  }

  // Transient offline failure — never cache
  return {
    cveId,
    existsOnInternet: null,
    source: 'offline-fallback',
    publishedScore: null,
    publishedVector: null,
    cwe: null,
    officialSummary: null,
    publishedAt: null,
    checkedAt: new Date().toISOString(),
    sourcesChecked: [...sourcesChecked],
    cvssVersion: null,
    offlineReason: lastOfflineReason ?? 'Upstream CVE registries unreachable',
  };
}

export async function verifyCveBatch(
  cveIds: string[],
  opts?: { fetchFn?: typeof fetch; bypassVitestGuard?: boolean; timeoutMs?: number },
): Promise<Map<string, CveInternetCheck>> {
  const unique = [...new Set(cveIds.map((c) => c.trim().toUpperCase()).filter((c) => CVE_ID_RE.test(c)))].slice(0, 5);
  const out = new Map<string, CveInternetCheck>();
  const hasTestSeam = Boolean(opts?.fetchFn || testFetchOverride || opts?.bypassVitestGuard);
  if ((process.env.VITEST && !hasTestSeam) || unique.length === 0) return out;
  const work = Promise.allSettled(unique.map((id) => verifyCveOnline(id, opts))).then((results) => {
    results.forEach((res, i) => {
      if (res.status === 'fulfilled') out.set(unique[i], res.value);
    });
    return out;
  });
  const budget = opts?.timeoutMs;
  if (!budget || budget <= 0) return work;
  // Bounded wait: slow upstream registries must never stall the caller (e.g.
  // /v1/ops/reports/dossier on Vercel's serverless/proxy time budget). The
  // abandoned lookups continue in the background and warm the CVE LRU cache.
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      work,
      new Promise<Map<string, CveInternetCheck>>((resolve) => {
        timer = setTimeout(() => resolve(new Map()), budget);
        timer.unref?.();
      }),
    ]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

// Poll NVD for CVEs modified since `since` (ISO). NVD mandates BOTH bounds with
// a ≤120-day window — we always send lastModEndDate=now and clamp the range.
export async function pollNvd(since?: string): Promise<{ advisories: CveAdvisory[]; total: number }> {
  const end = Date.now();
  const start = since ? Date.parse(since) : end - 24 * 60 * 60 * 1000;
  if (!Number.isFinite(start)) throw new Error('since: ISO timestamp required');
  const clamped = Math.max(start, end - 120 * 24 * 60 * 60 * 1000);
  const fmt = (t: number) => new Date(t).toISOString().slice(0, 23);
  const url =
    `https://services.nvd.nist.gov/rest/json/cves/2.0` +
    `?lastModStartDate=${encodeURIComponent(fmt(clamped))}&lastModEndDate=${encodeURIComponent(fmt(end))}&resultsPerPage=50`;
  const headers: Record<string, string> = {};
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;
  try {
    const r = await fetch(url, { headers, signal: AbortSignal.timeout(20000), redirect: 'error' });
    if (r.status === 403 || r.status === 429) throw new Error(`NVD throttled (HTTP ${r.status}) — set NVD_API_KEY or retry later`);
    if (!r.ok) throw new Error(`NVD HTTP ${r.status}`);
    const j = (await r.json()) as { totalResults?: number; vulnerabilities?: { cve: Record<string, unknown> }[] };
    const items = (j.vulnerabilities ?? []).map((v) => v.cve);
    const advisories = parseNvd(items as Parameters<typeof parseNvd>[0]);
    status.lastPollAt = new Date().toISOString();
    status.lastCount = advisories.length;
    status.lastError = null;
    status.source = 'nvd-api';
    return { advisories, total: j.totalResults ?? advisories.length };
  } catch (e) {
    status.lastError = (e as Error).message;
    throw e;
  }
}

// Optional LLM narration: rewrites the templated copilot reply grounded STRICTLY
// in the supplied tool summary. Returns null when unconfigured or on any failure
// (caller falls back to the template — narration never blocks answers).
export async function narrate(intent: string, toolSummary: string): Promise<string | null> {
  const base = process.env.LLM_API_URL;
  const key = process.env.LLM_API_KEY;
  if (!base || !key) return null;
  try {
    const r = await fetch(`${base.replace(/\/$/, '')}/chat/completions`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${key}` },
      signal: AbortSignal.timeout(15000),
      body: JSON.stringify({
        model: process.env.LLM_MODEL ?? 'gpt-4o-mini',
        temperature: 0.2,
        max_tokens: 400,
        messages: [
          { role: 'system', content: 'You narrate IoT security tool output. Use ONLY the provided tool data — never invent CVEs, paths, or numbers. Keep citations intact.' },
          { role: 'user', content: `Intent: ${intent}\nTool output:\n${toolSummary.slice(0, 4000)}` },
        ],
      }),
    });
    if (!r.ok) return null;
    const j = (await r.json()) as { choices?: { message?: { content?: string } }[] };
    const text = j.choices?.[0]?.message?.content?.trim();
    return text || null;
  } catch {
    return null;
  }
}
