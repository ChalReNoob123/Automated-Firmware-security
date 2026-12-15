'use client';
import { useId, useState } from 'react';
import { apiFetch } from '../lib/auth';
import { Badge, Code, glassGlow } from './ui';

export type CveOnlineSource = 'nvd-live' | 'mitre-cve-live' | 'circl-live' | 'cache' | 'offline-fallback' | string;

export type OnlineCveResult = {
  cveId: string;
  existsOnInternet: boolean | null;
  source: CveOnlineSource;
  sourcesChecked?: string[];
  publishedScore: number | null;
  publishedVector: string | null;
  cvssVersion?: string | null;
  effectiveCwe: string;
  effectiveCvss: number | null;
  officialSummary: string | null;
  statusLabel: string;
  exploitationMechanics: string;
  remediation: string;
  verificationStatus?: 'verified-online' | 'not-found-online' | 'offline-fallback';
  inferredSeverity?: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  inferredCvssScore?: number;
  conceptualExploitationSteps?: string[];
  remediationSteps?: string[];
  processExplanation?: string;
  offlineReason?: string | null;
};

const SOURCE_BADGE: Record<string, { label: string; tone: 'green' | 'cyan' | 'violet' | 'amber' | 'gray' }> = {
  'nvd-live': { label: 'NVD LIVE', tone: 'green' },
  'mitre-cve-live': { label: 'MITRE CVE LIVE', tone: 'green' },
  'circl-live': { label: 'CIRCL LIVE', tone: 'cyan' },
  cache: { label: 'VERIFIED CACHE', tone: 'violet' },
  'offline-fallback': { label: 'OFFLINE FALLBACK', tone: 'amber' },
};

const SEV_TONE: Record<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW', 'rose' | 'amber' | 'cyan' | 'gray'> = {
  CRITICAL: 'rose',
  HIGH: 'amber',
  MEDIUM: 'cyan',
  LOW: 'gray',
};

export default function CveVerifyPanel({
  suggestedCves = [],
  defaultCve = '',
  title = 'LIVE INTERNET CVE & ZERO-DAY VERIFIER (NVD 2.0 + MITRE + CIRCL)',
}: {
  suggestedCves?: { cveId: string; cwe?: string; cvss?: number }[];
  defaultCve?: string;
  title?: string;
}) {
  const cveFieldId = useId();
  const cweFieldId = useId();
  const [cveInput, setCveInput] = useState(defaultCve);
  const [cweInput, setCweInput] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const [res, setRes] = useState<OnlineCveResult | null>(null);

  const verify = async (cveToCheck = cveInput, cweToCheck = cweInput, cvssOpt?: number) => {
    const clean = cveToCheck.trim().toUpperCase();
    if (!/^CVE-\d{4}-\d{4,7}$/.test(clean)) {
      setErr('Enter a valid CVE identifier (example: CVE-2024-3094 or CVE-2026-99999).');
      return;
    }
    setCveInput(clean);
    setBusy(true);
    setErr('');
    try {
      const r = await apiFetch('/v1/ops/cve/verify', {
        method: 'POST',
        body: JSON.stringify({
          cveId: clean,
          ...(cweToCheck.trim() ? { cwe: cweToCheck.trim().toUpperCase() } : {}),
          ...(typeof cvssOpt === 'number' ? { cvss: cvssOpt } : {}),
        }),
      });
      const j = (await r.json().catch(() => ({}))) as OnlineCveResult & { error?: string };
      if (!r.ok) throw new Error(j.error ?? `Verification HTTP ${r.status}`);
      setRes(j);
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const srcBadge = res ? SOURCE_BADGE[res.source] ?? { label: res.source.toUpperCase(), tone: 'gray' as const } : null;
  const effectiveScore = res ? res.effectiveCvss ?? res.inferredCvssScore ?? null : null;

  return (
    <section className="sf-glass" onPointerMove={glassGlow} aria-label="Online CVE and CVSS verification" style={{ borderRadius: 14, padding: 14, marginTop: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
        <Badge tone="cyan">INTERNET CVE + CVSS CHECK</Badge>
        <strong style={{ fontSize: 12, letterSpacing: 1.2, color: '#e2e8f0' }}>{title}</strong>
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <label htmlFor={cveFieldId} style={{ position: 'absolute', width: 1, height: 1, overflow: 'hidden', clip: 'rect(0 0 0 0)' }}>
          CVE Identifier
        </label>
        <input
          id={cveFieldId}
          className="sf-input"
          placeholder="CVE-YYYY-NNNN (e.g. CVE-2020-11896 or CVE-2026-99999)"
          value={cveInput}
          onChange={(e) => setCveInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void verify();
          }}
          style={{ flex: '2 1 230px', fontSize: 12.5 }}
        />
        <label htmlFor={cweFieldId} style={{ position: 'absolute', width: 1, height: 1, overflow: 'hidden', clip: 'rect(0 0 0 0)' }}>
          Optional CWE Identifier
        </label>
        <input
          id={cweFieldId}
          className="sf-input"
          placeholder="Optional CWE (e.g. CWE-120)"
          value={cweInput}
          onChange={(e) => setCweInput(e.target.value)}
          onKeyDown={(e) => {
            if (e.key === 'Enter') void verify();
          }}
          style={{ flex: '1 1 130px', fontSize: 12.5 }}
        />
        <button type="button" className="sf-btn sf-btn-accent" disabled={busy} onClick={() => void verify()}>
          {busy ? 'Checking NVD / MITRE / CIRCL…' : 'Verify CVE Online'}
        </button>
      </div>
      {suggestedCves.length > 0 && (
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 8, alignItems: 'center' }}>
          <span style={{ fontSize: 11, color: '#94a3b8' }}>Check generated CVEs:</span>
          {suggestedCves.slice(0, 6).map((c) => (
            <button
              key={c.cveId}
              type="button"
              className="sf-btn"
              style={{ padding: '4px 9px', fontSize: 11, minHeight: 28 }}
              onClick={() => {
                if (c.cwe) setCweInput(c.cwe);
                void verify(c.cveId, c.cwe ?? '', c.cvss);
              }}
            >
              Verify {c.cveId}
            </button>
          ))}
        </div>
      )}
      {err && (
        <p role="alert" style={{ color: '#f87171', fontSize: 12.5, margin: '8px 0 0' }}>
          {err}
        </p>
      )}
      {res && (
        <div
          role="status"
          aria-live="polite"
          className="sf-hw-card"
          style={{
            marginTop: 10,
            borderColor:
              res.existsOnInternet === true
                ? 'rgba(52, 211, 153, 0.35)'
                : res.existsOnInternet === false
                  ? 'rgba(244, 63, 94, 0.45)'
                  : 'rgba(245, 158, 11, 0.35)',
          }}
        >
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            <Badge tone={res.existsOnInternet === true ? 'green' : res.existsOnInternet === false ? 'rose' : 'amber'}>
              {res.statusLabel}
            </Badge>
            <Code>{res.cveId}</Code>
            <Badge tone="violet">{res.effectiveCwe}</Badge>
            {res.inferredSeverity && <Badge tone={SEV_TONE[res.inferredSeverity]}>{res.inferredSeverity}</Badge>}
            {effectiveScore !== null && (
              <Badge tone="rose">
                CVSS{res.cvssVersion ? ` v${res.cvssVersion}` : ''} {effectiveScore}
              </Badge>
            )}
            {srcBadge && <Badge tone={srcBadge.tone}>{srcBadge.label}</Badge>}
            {res.verificationStatus && (
              <span style={{ fontSize: 11, color: '#94a3b8', marginLeft: 'auto', fontFamily: 'monospace' }}>
                {res.verificationStatus}
              </span>
            )}
          </div>

          {res.publishedVector && (
            <div style={{ fontSize: 11.5, color: '#67e8f9', fontFamily: 'monospace', marginTop: 6 }}>
              Vector: {res.publishedVector}
            </div>
          )}

          {res.officialSummary && (
            <div style={{ fontSize: 12, color: '#cbd5e1', marginTop: 6, lineHeight: 1.5 }}>{res.officialSummary}</div>
          )}

          {res.processExplanation && (
            <div style={{ fontSize: 11.5, color: '#a5f3fc', marginTop: 6, lineHeight: 1.45 }}>
              <strong>Verification Process:</strong> {res.processExplanation}
              {res.sourcesChecked && res.sourcesChecked.length > 0 ? ` (checked: ${res.sourcesChecked.join(', ')})` : ''}
            </div>
          )}

          {res.offlineReason && (
            <div style={{ fontSize: 11.5, color: '#fcd34d', marginTop: 4 }}>
              <strong>Fallback Notice:</strong> {res.offlineReason}
            </div>
          )}

          <div style={{ fontSize: 12, color: '#fda4af', marginTop: 6, lineHeight: 1.5 }}>
            <strong>Conceptual Exploitation Analysis:</strong> {res.exploitationMechanics}
          </div>

          {res.conceptualExploitationSteps && res.conceptualExploitationSteps.length > 0 && (
            <ol style={{ margin: '5px 0 0', paddingLeft: 18, fontSize: 11.5, color: '#fecdd3', lineHeight: 1.5 }}>
              {res.conceptualExploitationSteps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ol>
          )}

          <div style={{ fontSize: 12, color: '#6ee7b7', marginTop: 6, lineHeight: 1.5 }}>
            <strong>Expert Remediation:</strong> {res.remediation}
          </div>

          {res.remediationSteps && res.remediationSteps.length > 0 && (
            <ul style={{ margin: '5px 0 0', paddingLeft: 18, fontSize: 11.5, color: '#a7f3d0', lineHeight: 1.5 }}>
              {res.remediationSteps.map((step, i) => (
                <li key={i}>{step}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </section>
  );
}
