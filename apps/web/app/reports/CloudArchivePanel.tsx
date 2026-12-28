'use client';
import { useCallback, useEffect, useState } from 'react';
import { Badge, Card } from '../components/ui';
import { apiFetch, getAccess } from '../lib/auth';

type StoreStatus = {
  backend: 'supabase-rest' | 'postgres' | 'memory';
  supabaseConfigured: boolean;
  postgresConfigured: boolean;
  note: string;
};

type ArchivedReport = {
  id: string;
  reportKind: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  riskScore: number;
  findingsCount: number;
  cvesCount: number;
  provenance: string;
  sha256Digest: string;
  createdAt: string;
};

type Analytics = {
  totalReports: number;
  avgRiskScore: number;
  totalFindings: number;
  totalCves: number;
};

const SEV_TONE: Record<ArchivedReport['severity'], 'rose' | 'amber' | 'cyan' | 'green' | 'gray'> = {
  critical: 'rose',
  high: 'amber',
  medium: 'cyan',
  low: 'green',
  info: 'gray',
};

export default function CloudArchivePanel({
  defaultTitle,
  defaultRiskScore,
  defaultFindingsCount,
  defaultCvesCount,
  defaultSummary,
  getPayload,
}: {
  defaultTitle: string;
  defaultRiskScore: number;
  defaultFindingsCount: number;
  defaultCvesCount: number;
  defaultSummary: string;
  getPayload: () => Record<string, unknown>;
}) {
  const [status, setStatus] = useState<StoreStatus | null>(null);
  const [signedIn, setSignedIn] = useState<boolean>(false);
  const [reports, setReports] = useState<ArchivedReport[]>([]);
  const [analytics, setAnalytics] = useState<Analytics | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const loadStatusAndList = useCallback(async () => {
    try {
      const sr = await apiFetch('/v1/reports-store/status', { cache: 'no-store' });
      if (sr.ok) setStatus((await sr.json()) as StoreStatus);
    } catch {
      /* offline */
    }
    const tok = await getAccess();
    if (!tok) {
      setSignedIn(false);
      return;
    }
    setSignedIn(true);
    try {
      const lr = await apiFetch('/v1/reports-store?limit=20', { cache: 'no-store' });
      if (lr.ok) {
        const j = (await lr.json()) as {
          status?: StoreStatus;
          reports?: ArchivedReport[];
          analytics?: Analytics;
        };
        if (j.status) setStatus(j.status);
        setReports(j.reports ?? []);
        setAnalytics(j.analytics ?? null);
      }
    } catch {
      /* non-fatal */
    }
  }, []);

  useEffect(() => {
    void loadStatusAndList();
  }, [loadStatusAndList]);

  const saveSnapshot = async () => {
    setBusy(true);
    setErr(null);
    setNotice(null);
    try {
      const sev: ArchivedReport['severity'] =
        defaultRiskScore >= 85 ? 'critical' : defaultRiskScore >= 60 ? 'high' : defaultRiskScore >= 35 ? 'medium' : 'info';
      const r = await apiFetch('/v1/reports-store', {
        method: 'POST',
        body: JSON.stringify({
          reportKind: 'executive-dossier',
          title: defaultTitle.slice(0, 150),
          severity: sev,
          riskScore: Math.max(0, Math.min(100, defaultRiskScore)),
          findingsCount: Math.max(0, defaultFindingsCount),
          cvesCount: Math.max(0, defaultCvesCount),
          provenance: 'engine-corroborated',
          summary: defaultSummary.slice(0, 1500),
          payload: getPayload(),
        }),
      });
      const j = (await r.json().catch(() => ({}))) as { error?: string; backend?: string; report?: ArchivedReport };
      if (!r.ok) {
        throw new Error(j.error ?? `Save failed (HTTP ${r.status})`);
      }
      setNotice(`Saved to ${j.backend ?? 'store'} · SHA-256 ${j.report?.sha256Digest?.slice(0, 14) ?? 'ok'}…`);
      await loadStatusAndList();
    } catch (e) {
      setErr(e instanceof Error ? e.message : 'Unable to save report snapshot');
    } finally {
      setBusy(false);
    }
  };

  const removeReport = async (id: string) => {
    try {
      const r = await apiFetch(`/v1/reports-store/${encodeURIComponent(id)}`, { method: 'DELETE' });
      if (r.ok) {
        setReports((prev) => prev.filter((item) => item.id !== id));
        void loadStatusAndList();
      }
    } catch {
      /* ignore */
    }
  };

  const backendBadge =
    status?.backend === 'supabase-rest'
      ? { tone: 'green' as const, label: 'SUPABASE LIVE' }
      : status?.backend === 'postgres'
        ? { tone: 'cyan' as const, label: 'POSTGRES LIVE' }
        : { tone: 'amber' as const, label: 'MEMORY FALLBACK' };

  return (
    <Card style={{ marginTop: 0, marginBottom: 16 }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
          <Badge tone={backendBadge.tone}>{backendBadge.label}</Badge>
          <strong style={{ fontSize: 13.5, color: '#f1f5f9' }}>Supabase / Cloud Report Archive</strong>
          {analytics && (
            <span style={{ fontSize: 11.5, color: '#94a3b8' }}>
              {analytics.totalReports} saved · Avg risk {analytics.avgRiskScore} · {analytics.totalCves} CVEs
            </span>
          )}
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          {signedIn ? (
            <>
              <button
                type="button"
                className="sf-btn sf-btn-accent"
                disabled={busy}
                style={{ fontSize: 11.5, padding: '5px 12px' }}
                onClick={() => void saveSnapshot()}
              >
                {busy ? 'Saving…' : 'Save Snapshot to Store'}
              </button>
              <button
                type="button"
                className="sf-btn"
                style={{ fontSize: 11.5, padding: '5px 10px' }}
                onClick={() => void loadStatusAndList()}
              >
                Refresh
              </button>
            </>
          ) : (
            <a href="/login?next=/reports" className="sf-btn" style={{ fontSize: 11.5, padding: '5px 10px' }}>
              Sign in to archive
            </a>
          )}
        </div>
      </div>

      {status?.note && (
        <p style={{ margin: '6px 0 0', fontSize: 11.5, color: '#94a3b8' }}>
          {status.note}
        </p>
      )}
      {notice && <p role="status" style={{ margin: '6px 0 0', fontSize: 12, color: '#6ee7b7' }}>{notice}</p>}
      {err && <p role="alert" style={{ margin: '6px 0 0', fontSize: 12, color: '#fda4af' }}>{err}</p>}

      {signedIn && reports.length > 0 && (
        <div style={{ overflowX: 'auto', marginTop: 10 }}>
          <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
            <thead>
              <tr style={{ textAlign: 'left', color: '#94a3b8', borderBottom: '1px solid rgba(148,163,184,0.16)' }}>
                <th style={{ padding: '6px 6px' }}>Title</th>
                <th style={{ padding: '6px 6px' }}>Severity</th>
                <th style={{ padding: '6px 6px' }}>Risk</th>
                <th style={{ padding: '6px 6px' }}>Findings / CVEs</th>
                <th style={{ padding: '6px 6px' }}>Digest</th>
                <th style={{ padding: '6px 6px' }} />
              </tr>
            </thead>
            <tbody>
              {reports.slice(0, 8).map((item) => (
                <tr key={item.id} style={{ borderBottom: '1px solid rgba(148,163,184,0.08)' }}>
                  <td style={{ padding: '6px 6px', color: '#f1f5f9', fontWeight: 600 }}>{item.title}</td>
                  <td style={{ padding: '6px 6px' }}>
                    <Badge tone={SEV_TONE[item.severity]}>{item.severity.toUpperCase()}</Badge>
                  </td>
                  <td style={{ padding: '6px 6px', fontFamily: 'monospace', color: '#67e8f9' }}>{item.riskScore}/100</td>
                  <td style={{ padding: '6px 6px', color: '#cbd5e1' }}>{item.findingsCount} / {item.cvesCount}</td>
                  <td style={{ padding: '6px 6px', fontFamily: 'monospace', color: '#94a3b8' }}>{item.sha256Digest.slice(0, 12)}…</td>
                  <td style={{ padding: '6px 6px', textAlign: 'right' }}>
                    <button
                      type="button"
                      className="sf-btn"
                      style={{ fontSize: 10.5, padding: '2px 8px' }}
                      onClick={() => void removeReport(item.id)}
                    >
                      Delete
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
