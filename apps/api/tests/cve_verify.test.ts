import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { clearCveCacheForTest, setCveFetchForTest, verifyCveBatch, verifyCveOnline } from '../src/intel.js';
import { explainZeroDayVector } from '../src/services/deviceAssurance.js';

function jsonRes(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

function parseMockUrl(input: string | URL | Request): URL {
  const raw = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
  return new URL(raw);
}

describe('Online CVE/CVSS Verification & Zero-Day Guidance', () => {
  beforeEach(() => {
    clearCveCacheForTest();
    setCveFetchForTest(null);
  });

  afterEach(() => {
    setCveFetchForTest(null);
    clearCveCacheForTest();
  });

  it('rejects malformed CVE IDs before any network lookup', async () => {
    await expect(verifyCveOnline('not-a-cve')).rejects.toThrow('cveId must match CVE-YYYY-NNNN');
    await expect(verifyCveOnline('CVE-2024-12')).rejects.toThrow('cveId must match CVE-YYYY-NNNN');
  });

  it('returns deterministic offline-fallback under VITEST when no fetch seam is active', async () => {
    const res = await verifyCveOnline('CVE-2021-44228');
    expect(res.cveId).toBe('CVE-2021-44228');
    expect(res.existsOnInternet).toBeNull();
    expect(res.source).toBe('offline-fallback');
    expect(res.offlineReason).toContain('VITEST');
  });

  it('verifies valid CVE via NVD 2.0 with allowlisted HTTPS, redirect:error, and 24h LRU caching', async () => {
    let calls = 0;
    const mockFetch: typeof fetch = async (input, init) => {
      calls++;
      const parsed = parseMockUrl(input);
      expect(parsed.protocol).toBe('https:');
      expect(parsed.hostname).toBe('services.nvd.nist.gov');
      expect(parsed.pathname).toBe('/rest/json/cves/2.0');
      expect(parsed.searchParams.get('cveId')).toBe('CVE-2020-11896');
      expect(init?.redirect).toBe('error');
      return jsonRes({
        totalResults: 1,
        vulnerabilities: [
          {
            cve: {
              published: '2020-06-16T00:00:00Z',
              descriptions: [{ lang: 'en', value: 'Treck TCP/IP stack IPv4 tunneling out-of-bounds write.' }],
              weaknesses: [{ description: [{ lang: 'en', value: 'CWE-120' }] }],
              metrics: {
                cvssMetricV31: [
                  { cvssData: { baseScore: 9.8, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
                ],
              },
            },
          },
        ],
      });
    };

    const first = await verifyCveOnline('cve-2020-11896', { fetchFn: mockFetch });
    expect(first.cveId).toBe('CVE-2020-11896');
    expect(first.existsOnInternet).toBe(true);
    expect(first.source).toBe('nvd-live');
    expect(first.publishedScore).toBe(9.8);
    expect(first.cvssVersion).toBe('3.1');
    expect(first.cwe).toBe('CWE-120');
    expect(first.sourcesChecked).toEqual(['nvd']);
    expect(calls).toBe(1);

    const second = await verifyCveOnline('CVE-2020-11896', { fetchFn: mockFetch });
    expect(second.source).toBe('cache');
    expect(second.publishedScore).toBe(9.8);
    expect(calls).toBe(1);
  });

  it('falls back to MITRE CVE Services v5 and CIRCL when earlier registries miss or fail', async () => {
    const mitreFetch: typeof fetch = async (input) => {
      const parsed = parseMockUrl(input);
      if (parsed.protocol === 'https:' && parsed.hostname === 'services.nvd.nist.gov') {
        throw new Error('NVD timeout');
      }
      if (parsed.protocol === 'https:' && parsed.hostname === 'cveawg.mitre.org') {
        return jsonRes({
          cveMetadata: { state: 'PUBLISHED', datePublished: '2024-02-01T12:00:00Z' },
          containers: {
            cna: {
              descriptions: [{ lang: 'en', value: 'Heap overflow in embedded HTTP handler.' }],
              problemTypes: [{ descriptions: [{ cweId: 'CWE-122' }] }],
              metrics: [{ cvssV4_0: { baseScore: 9.3, vectorString: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H' } }],
            },
          },
        });
      }
      return new Response('unexpected', { status: 500 });
    };

    const mitreHit = await verifyCveOnline('CVE-2024-0001', { fetchFn: mitreFetch });
    expect(mitreHit.existsOnInternet).toBe(true);
    expect(mitreHit.source).toBe('mitre-cve-live');
    expect(mitreHit.cvssVersion).toBe('4.0');
    expect(mitreHit.publishedScore).toBe(9.3);
    expect(mitreHit.cwe).toBe('CWE-122');
    expect(mitreHit.sourcesChecked).toEqual(['nvd', 'mitre-cve']);

    const circlFetch: typeof fetch = async (input) => {
      const parsed = parseMockUrl(input);
      if (
        parsed.protocol === 'https:' &&
        (parsed.hostname === 'services.nvd.nist.gov' || parsed.hostname === 'cveawg.mitre.org')
      ) {
        return new Response('upstream error', { status: 503 });
      }
      if (parsed.protocol === 'https:' && parsed.hostname === 'cve.circl.lu') {
        return jsonRes({
          cvss3: 8.1,
          cwe: 'CWE-78',
          summary: 'Command injection in router web CGI.',
          Published: '2023-05-01T00:00:00Z',
        });
      }
      return new Response('unexpected', { status: 500 });
    };

    const circlHit = await verifyCveOnline('CVE-2023-9991', { fetchFn: circlFetch });
    expect(circlHit.existsOnInternet).toBe(true);
    expect(circlHit.source).toBe('circl-live');
    expect(circlHit.publishedScore).toBe(8.1);
    expect(circlHit.cwe).toBe('CWE-78');
    expect(circlHit.sourcesChecked).toEqual(['nvd', 'mitre-cve', 'circl']);
  });

  it('confirms non-existent CVEs with 6h negative cache and never caches transient offline errors', async () => {
    let notFoundCalls = 0;
    const notFoundFetch: typeof fetch = async (input) => {
      notFoundCalls++;
      const parsed = parseMockUrl(input);
      if (parsed.protocol === 'https:' && parsed.hostname === 'services.nvd.nist.gov') {
        return jsonRes({ totalResults: 0, vulnerabilities: [] });
      }
      return new Response('null', { status: 404 });
    };

    const missing = await verifyCveOnline('CVE-2099-99999', { fetchFn: notFoundFetch });
    expect(missing.existsOnInternet).toBe(false);
    expect(missing.source).toBe('nvd-live');
    expect(notFoundCalls).toBe(3);

    const cachedMissing = await verifyCveOnline('CVE-2099-99999', { fetchFn: notFoundFetch });
    expect(cachedMissing.existsOnInternet).toBe(false);
    expect(cachedMissing.source).toBe('cache');
    expect(notFoundCalls).toBe(3);

    // Offline transient error should NOT be cached
    let attempt = 0;
    const flakyFetch: typeof fetch = async (input) => {
      attempt++;
      if (attempt <= 3) throw new Error('ECONNREFUSED');
      const parsed = parseMockUrl(input);
      if (parsed.protocol === 'https:' && parsed.hostname === 'services.nvd.nist.gov') {
        return jsonRes({
          totalResults: 1,
          vulnerabilities: [{ cve: { descriptions: [{ lang: 'en', value: 'Recovered entry' }] } }],
        });
      }
      return new Response('null', { status: 404 });
    };

    const offline = await verifyCveOnline('CVE-2025-1234', { fetchFn: flakyFetch });
    expect(offline.existsOnInternet).toBeNull();
    expect(offline.source).toBe('offline-fallback');
    expect(offline.offlineReason).toBeTruthy();

    const recovered = await verifyCveOnline('CVE-2025-1234', { fetchFn: flakyFetch });
    expect(recovered.existsOnInternet).toBe(true);
    expect(recovered.source).toBe('nvd-live');
  });

  it('supports setCveFetchForTest seam, verifyCveBatch, and bounded 500-entry LRU eviction', async () => {
    let fetchCalls = 0;
    setCveFetchForTest(async () => {
      fetchCalls++;
      return jsonRes({
        totalResults: 1,
        vulnerabilities: [{ cve: { descriptions: [{ lang: 'en', value: 'Mocked via global test seam' }] } }],
      });
    });

    const batch = await verifyCveBatch(['CVE-2022-0001', 'CVE-2022-0002']);
    expect(batch.size).toBe(2);
    expect(batch.get('CVE-2022-0001')?.source).toBe('nvd-live');

    // Fill cache to 500 entries and verify LRU eviction
    clearCveCacheForTest();
    fetchCalls = 0;
    for (let i = 1; i <= 500; i++) {
      const id = `CVE-2024-${String(1000 + i)}`;
      await verifyCveOnline(id);
    }
    expect(fetchCalls).toBe(500);

    // Touch CVE-2024-1001 so it becomes most recently used, then insert 501st entry to evict CVE-2024-1002
    const hit1 = await verifyCveOnline('CVE-2024-1001');
    expect(hit1.source).toBe('cache');
    expect(fetchCalls).toBe(500);

    await verifyCveOnline('CVE-2024-1999');
    expect(fetchCalls).toBe(501);

    const stillCached = await verifyCveOnline('CVE-2024-1001');
    expect(stillCached.source).toBe('cache');
    expect(fetchCalls).toBe(501);

    const evicted = await verifyCveOnline('CVE-2024-1002');
    expect(evicted.source).toBe('nvd-live');
    expect(fetchCalls).toBe(502);
  });

  it('generates structured conceptual exploitation & remediation guidance for verified, non-existent, and offline CVEs', () => {
    const nonExistent = explainZeroDayVector({
      cveId: 'CVE-2099-77777',
      cwe: 'CWE-78',
      cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      existsOnInternet: false,
      sourcesChecked: ['nvd', 'mitre-cve', 'circl'],
    });
    expect(nonExistent.verificationStatus).toBe('not-found-online');
    expect(nonExistent.inferredSeverity).toBe('CRITICAL');
    expect(nonExistent.inferredCvssScore).toBeGreaterThanOrEqual(9.0);
    expect(nonExistent.conceptualExploitationSteps).toHaveLength(4);
    expect(nonExistent.conceptualExploitationSteps[0]).toContain('1. Preconditions:');
    expect(nonExistent.conceptualExploitationSteps[3]).toContain('4. Post-Exploitation Impact:');
    expect(nonExistent.remediationSteps.length).toBeGreaterThanOrEqual(4);
    expect(nonExistent.processExplanation).toContain('no published entry exists');
    expect(nonExistent.exploitationMechanics.length).toBeGreaterThan(20);
    expect(nonExistent.remediation.length).toBeGreaterThan(20);

    const verified = explainZeroDayVector({
      cveId: 'CVE-2020-11896',
      cwe: 'CWE-120',
      cvss: 9.8,
      existsOnInternet: true,
      source: 'nvd-live',
      officialSummary: 'Out-of-bounds write in IPv4 tunneling.',
    });
    expect(verified.verificationStatus).toBe('verified-online');
    expect(verified.inferredSeverity).toBe('CRITICAL');
    expect(verified.inferredCvssScore).toBe(9.8);
    expect(verified.processExplanation).toContain('confirmed published record');

    const offline = explainZeroDayVector({
      cveId: 'CVE-2026-0009',
      cwe: 'CWE-338',
      existsOnInternet: null,
    });
    expect(offline.verificationStatus).toBe('offline-fallback');
    expect(offline.inferredSeverity).toBe('HIGH');
    expect(offline.conceptualExploitationSteps).toHaveLength(4);
    expect(offline.processExplanation).toContain('graceful offline fallback');
  });
});
