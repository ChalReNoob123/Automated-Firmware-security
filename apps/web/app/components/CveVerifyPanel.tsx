'use client';
import { useState } from 'react';
import { apiFetch } from '../lib/auth';
import { Badge, Code, glassGlow } from './ui';

export type OnlineCveResult = {
  cveId: string;
  existsOnInternet: boolean | null;
  source: string;
  publishedScore: number | null;
  publishedVector: string | null;
  effectiveCwe: string;
  effectiveCvss: number | null;
  officialSummary: string | null;
  statusLabel: string;
  exploitationMechanics: string;
  remediation: string;
};

export default function CveVerifyPanel({
  suggestedCves = [],
  defaultCve = '',
  title = 'LIVE INTERNET CVE & ZERO-DAY VERIFIER (NVD 2.0 + CIRCL)',
}: {
  suggestedCves?: { cveId: string; cwe?: string; cvss?: number }[];
  defaultCve?: string;
  title?: string;
}) {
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

  return (
    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 14, padding: 14, marginTop: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
        <Badge tone="cyan">INTERNET CVE + CVSS CHECK</Badge>
        <strong style={{ fontSize: 12, letterSpacing: 1.2, color: '#e2e8f0' }}>{title}</strong>
      </div>
      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
        <input
          className="sf-input"
          placeholder="CVE-YYYY-NNNN (e.g. CVE-2020-11896 or CVE-2026-99999)"
          value={cveInput}
          onChange={(e) => setCveInput(e.target.value)}
          style={{ flex: '2 1 230px', fontSize: 12.5 }}
        />
        <input
          className="sf-input"
          placeholder="Optional CWE (e.g. CWE-120)"
          value={cweInput}
          onChange={(e) => setCweInput(e.target.value)}
          style={{ flex: '1 1 130px', fontSize: 12.5 }}
        />
        <button type="button" className="sf-btn sf-btn-accent" disabled={busy} onClick={() => void verify()}>
          {busy ? 'Checking NVD / CIRCL…' : 'Verify CVE Online'}
        </button>
      </div>
      {suggestedCves.length > 0 && (
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 8, alignItems: 'center' }}>
          <span style={{ fontSize: 11, color: '#64748b' }}>Check generated CVEs:</span>
          {suggestedCves.slice(0, 6).map((c) => (
            <button
              key={c.cveId}
              type="button"
              className="sf-btn"
              style={{ padding: '3px 8px', fontSize: 11 }}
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
      {err && <p style={{ color: '#f87171', fontSize: 12.5, margin: '8px 0 0' }}>{err}</p>}
      {res && (
        <div
          className="sf-hw-card"
          style={{
            marginTop: 10,
            borderColor:
              res.existsOnInternet === true
                ? 'rgba(52, 211, 153, 0.35)'
                : res.existsOnInternet === false
                  ? 'rgba(244, 63, 94, 0.45)'
                  : 'rgba(148, 163, 184, 0.25)',
          }}
        >
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
            <Badge tone={res.existsOnInternet === true ? 'green' : res.existsOnInternet === false ? 'rose' : 'amber'}>
              {res.statusLabel}
            </Badge>
            <Code>{res.cveId}</Code>
            <Badge tone="violet">{res.effectiveCwe}</Badge>
            {res.effectiveCvss !== null && <Badge tone="rose">CVSS {res.effectiveCvss}</Badge>}
            <span style={{ fontSize: 11, color: '#64748b', marginLeft: 'auto' }}>source: {res.source}</span>
          </div>
          {res.publishedVector && (
            <div style={{ fontSize: 11.5, color: '#67e8f9', fontFamily: 'monospace', marginTop: 3 }}>
              Vector: {res.publishedVector}
            </div>
          )}
          {res.officialSummary && (
            <div style={{ fontSize: 12, color: '#cbd5e1', marginTop: 4, lineHeight: 1.45 }}>{res.officialSummary}</div>
          )}
          <div style={{ fontSize: 12, color: '#fda4af', marginTop: 5, lineHeight: 1.5 }}>
            <b>How It Can Be Exploited:</b> {res.exploitationMechanics}
          </div>
          <div style={{ fontSize: 12, color: '#6ee7b7', marginTop: 4, lineHeight: 1.5 }}>
            <b>Expert Remediation:</b> {res.remediation}
          </div>
        </div>
      )}
    </div>
  );
}
