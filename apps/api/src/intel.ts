import { parseNvd, type CveAdvisory } from '@sentinelforge/workers';

// Live intelligence wiring (all best-effort with honest fallbacks):
// - NVD 2.0 poller (optional NVD_API_KEY raises the rate limit 5→50 req/30s)
// - LLM narration for Copilot (any OpenAI-compatible endpoint via LLM_API_URL/KEY)

type FeedStatus = { lastPollAt: string | null; lastCount: number; lastError: string | null; source: string };
const status: FeedStatus = { lastPollAt: null, lastCount: 0, lastError: null, source: 'not-polled' };

export function feedStatus(): FeedStatus {
  return { ...status };
}

export type CveInternetCheck = {
  cveId: string;
  existsOnInternet: boolean | null; // true = confirmed in NVD/CIRCL, false = unpublished / zero-day candidate, null = network unavailable
  source: 'nvd-live' | 'circl-live' | 'cache' | 'offline-fallback';
  publishedScore: number | null;
  publishedVector: string | null;
  cwe: string | null;
  officialSummary: string | null;
  publishedAt: string | null;
  checkedAt: string;
};

const CVE_ID_RE = /^CVE-\d{4}-\d{4,7}$/i;
const cveCache = new Map<string, { val: CveInternetCheck; expiresAt: number }>();

export async function verifyCveOnline(rawCveId: string): Promise<CveInternetCheck> {
  const cveId = rawCveId.trim().toUpperCase();
  if (!CVE_ID_RE.test(cveId)) {
    throw new Error('cveId must match CVE-YYYY-NNNN');
  }

  const now = Date.now();
  const cached = cveCache.get(cveId);
  if (cached && cached.expiresAt > now) {
    return { ...cached.val, source: 'cache' };
  }
  if (cveCache.size > 500) cveCache.clear();

  const headers: Record<string, string> = { Accept: 'application/json' };
  if (process.env.NVD_API_KEY) headers.apiKey = process.env.NVD_API_KEY;

  let nvdSawZero = false;
  try {
    const nvdUrl = `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveId)}`;
    const r = await fetch(nvdUrl, { headers, signal: AbortSignal.timeout(4500), redirect: 'error' });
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
        };
        cveCache.set(cveId, { val: out, expiresAt: now + 24 * 60 * 60 * 1000 });
        return out;
      }
      if (j.totalResults === 0) nvdSawZero = true;
    }
  } catch {
    /* try secondary CIRCL source below */
  }

  try {
    const circlUrl = `https://cve.circl.lu/api/cve/${encodeURIComponent(cveId)}`;
    const r2 = await fetch(circlUrl, { headers: { Accept: 'application/json' }, signal: AbortSignal.timeout(3500), redirect: 'error' });
    if (r2.status === 404 || (r2.ok && (await r2.clone().text()).trim() === 'null')) {
      const missing: CveInternetCheck = {
        cveId,
        existsOnInternet: false,
        source: nvdSawZero ? 'nvd-live' : 'circl-live',
        publishedScore: null,
        publishedVector: null,
        cwe: null,
        officialSummary: null,
        publishedAt: null,
        checkedAt: new Date().toISOString(),
      };
      cveCache.set(cveId, { val: missing, expiresAt: now + 6 * 60 * 60 * 1000 });
      return missing;
    }
    if (r2.ok) {
      const c = (await r2.json()) as { cvss?: number; cvss3?: number; summary?: string; cwe?: string; Published?: string } | null;
      if (c && (c.summary || c.cvss || c.cvss3)) {
        const out: CveInternetCheck = {
          cveId,
          existsOnInternet: true,
          source: 'circl-live',
          publishedScore: Number(c.cvss3 ?? c.cvss) || null,
          publishedVector: null,
          cwe: c.cwe ?? null,
          officialSummary: c.summary ?? null,
          publishedAt: c.Published ?? null,
          checkedAt: new Date().toISOString(),
        };
        cveCache.set(cveId, { val: out, expiresAt: now + 24 * 60 * 60 * 1000 });
        return out;
      }
    }
  } catch {
    /* network unreachable */
  }

  if (nvdSawZero) {
    const notFound: CveInternetCheck = {
      cveId,
      existsOnInternet: false,
      source: 'nvd-live',
      publishedScore: null,
      publishedVector: null,
      cwe: null,
      officialSummary: null,
      publishedAt: null,
      checkedAt: new Date().toISOString(),
    };
    cveCache.set(cveId, { val: notFound, expiresAt: now + 6 * 60 * 60 * 1000 });
    return notFound;
  }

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
  };
}

export async function verifyCveBatch(cveIds: string[]): Promise<Map<string, CveInternetCheck>> {
  const unique = [...new Set(cveIds.map((c) => c.trim().toUpperCase()).filter((c) => CVE_ID_RE.test(c)))].slice(0, 5);
  const out = new Map<string, CveInternetCheck>();
  if (process.env.VITEST || unique.length === 0) return out;
  const results = await Promise.allSettled(unique.map((id) => verifyCveOnline(id)));
  results.forEach((res, i) => {
    if (res.status === 'fulfilled') out.set(unique[i], res.value);
  });
  return out;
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
    const r = await fetch(url, { headers, signal: AbortSignal.timeout(20000) });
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
