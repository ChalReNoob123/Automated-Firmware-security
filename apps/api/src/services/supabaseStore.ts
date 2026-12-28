import { createHash, randomUUID } from 'node:crypto';
import { pool } from '../db.js';

export type ReportKind =
  | 'executive-dossier'
  | 'attack-simulation'
  | 'ml-scan'
  | 'device-lab'
  | 'zero-day-hunt'
  | 'compliance-vex';

export type ReportSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type StoredReportRecord = {
  id: string;
  orgId: string;
  createdBy: string;
  reportKind: ReportKind;
  title: string;
  deviceId: string | null;
  firmwareId: string | null;
  severity: ReportSeverity;
  riskScore: number;
  findingsCount: number;
  cvesCount: number;
  provenance: string;
  sha256Digest: string;
  summary: string;
  payload: Record<string, unknown>;
  createdAt: string;
};

export type PersistenceBackendMode = 'supabase-rest' | 'postgres' | 'memory';

export type SupabaseStoreStatus = {
  backend: PersistenceBackendMode;
  supabaseConfigured: boolean;
  postgresConfigured: boolean;
  urlValid: boolean;
  schemaReady: boolean;
  reportsInMemoryFallback: number;
  note: string;
};

export type SaveReportInput = {
  orgId: string;
  createdBy: string;
  reportKind: ReportKind;
  title: string;
  deviceId?: string | null;
  firmwareId?: string | null;
  severity: ReportSeverity;
  riskScore: number;
  findingsCount: number;
  cvesCount: number;
  provenance?: string;
  summary: string;
  payload: Record<string, unknown>;
};

export type ReportAnalyticsSummary = {
  totalReports: number;
  avgRiskScore: number;
  totalFindings: number;
  totalCves: number;
  bySeverity: Record<ReportSeverity, number>;
  byKind: Record<string, number>;
  daily: { day: string; reports: number; avgRisk: number }[];
};

const MAX_MEMORY_REPORTS = 250;
const memoryReports = new Map<string, StoredReportRecord>();
let pgTableEnsured = false;

function readSupabaseConfig(): { url: string; key: string; valid: boolean } {
  const rawUrl = (process.env.SUPABASE_URL ?? '').trim().replace(/\/+$/, '');
  const key = (process.env.SUPABASE_SERVICE_ROLE_KEY ?? '').trim();
  if (!rawUrl || !key) return { url: '', key: '', valid: false };
  try {
    const parsed = new URL(rawUrl);
    const isLocal = parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1';
    const okProto = parsed.protocol === 'https:' || (isLocal && parsed.protocol === 'http:');
    if (!okProto) return { url: '', key: '', valid: false };
    return { url: `${parsed.origin}`, key, valid: true };
  } catch {
    return { url: '', key: '', valid: false };
  }
}

export function getActiveReportBackend(): PersistenceBackendMode {
  const sb = readSupabaseConfig();
  if (sb.valid) return 'supabase-rest';
  if (pool) return 'postgres';
  return 'memory';
}

export function getSupabaseStatus(): SupabaseStoreStatus {
  const sb = readSupabaseConfig();
  const hasPg = Boolean(pool);
  const backend = getActiveReportBackend();
  const note =
    backend === 'supabase-rest'
      ? 'Connected to Supabase PostgREST API (HTTPS service-role).'
      : backend === 'postgres'
        ? 'Connected to PostgreSQL pool (set SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY for Supabase REST + RLS).'
        : 'Using bounded in-memory report fallback (configure SUPABASE_URL + SUPABASE_SERVICE_ROLE_KEY or DATABASE_URL for persistent cloud storage).';
  return {
    backend,
    supabaseConfigured: sb.valid,
    postgresConfigured: hasPg,
    urlValid: sb.valid,
    schemaReady: backend === 'supabase-rest' ? true : backend === 'postgres' ? pgTableEnsured : true,
    reportsInMemoryFallback: memoryReports.size,
    note,
  };
}

function digestReport(input: SaveReportInput): string {
  return createHash('sha256')
    .update(
      JSON.stringify({
        orgId: input.orgId,
        reportKind: input.reportKind,
        title: input.title,
        severity: input.severity,
        riskScore: input.riskScore,
        findingsCount: input.findingsCount,
        cvesCount: input.cvesCount,
        payload: input.payload,
      }),
    )
    .digest('hex');
}

function mapDbRow(row: Record<string, unknown>): StoredReportRecord {
  return {
    id: String(row.id),
    orgId: String(row.org_id),
    createdBy: String(row.created_by),
    reportKind: row.report_kind as ReportKind,
    title: String(row.title),
    deviceId: row.device_id ? String(row.device_id) : null,
    firmwareId: row.firmware_id ? String(row.firmware_id) : null,
    severity: row.severity as ReportSeverity,
    riskScore: Number(row.risk_score ?? 0),
    findingsCount: Number(row.findings_count ?? 0),
    cvesCount: Number(row.cves_count ?? 0),
    provenance: String(row.provenance ?? 'engine-corroborated'),
    sha256Digest: String(row.sha256_digest ?? ''),
    summary: String(row.summary ?? ''),
    payload: (row.payload && typeof row.payload === 'object' ? row.payload : {}) as Record<string, unknown>,
    createdAt: row.created_at ? new Date(String(row.created_at)).toISOString() : new Date().toISOString(),
  };
}

async function ensurePgTables(): Promise<void> {
  if (!pool || pgTableEnsured) return;
  await pool.query(`
    CREATE TABLE IF NOT EXISTS sf_reports (
      id TEXT PRIMARY KEY,
      org_id TEXT NOT NULL,
      created_by TEXT NOT NULL,
      report_kind TEXT NOT NULL DEFAULT 'executive-dossier',
      title TEXT NOT NULL,
      device_id TEXT,
      firmware_id TEXT,
      severity TEXT NOT NULL DEFAULT 'info',
      risk_score NUMERIC(5,2) NOT NULL DEFAULT 0,
      findings_count INTEGER NOT NULL DEFAULT 0,
      cves_count INTEGER NOT NULL DEFAULT 0,
      provenance TEXT NOT NULL DEFAULT 'engine-corroborated',
      sha256_digest TEXT NOT NULL,
      summary TEXT NOT NULL DEFAULT '',
      payload JSONB NOT NULL DEFAULT '{}'::jsonb,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE INDEX IF NOT EXISTS idx_sf_reports_org_created ON sf_reports (org_id, created_at DESC);
  `);
  pgTableEnsured = true;
}

async function sbFetch(pathAndQuery: string, init: RequestInit = {}): Promise<Response> {
  const sb = readSupabaseConfig();
  if (!sb.valid) throw new Error('Supabase not configured');
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    return await fetch(`${sb.url}/rest/v1/${pathAndQuery}`, {
      ...init,
      signal: controller.signal,
      headers: {
        apikey: sb.key,
        Authorization: `Bearer ${sb.key}`,
        'Content-Type': 'application/json',
        ...(init.headers ?? {}),
      },
    });
  } finally {
    clearTimeout(timer);
  }
}

export async function saveReportRecord(input: SaveReportInput): Promise<{ backend: PersistenceBackendMode; report: StoredReportRecord }> {
  const id = randomUUID();
  const createdAt = new Date().toISOString();
  const sha256Digest = digestReport(input);
  const record: StoredReportRecord = {
    id,
    orgId: input.orgId,
    createdBy: input.createdBy,
    reportKind: input.reportKind,
    title: input.title,
    deviceId: input.deviceId ?? null,
    firmwareId: input.firmwareId ?? null,
    severity: input.severity,
    riskScore: Math.max(0, Math.min(100, Number(input.riskScore) || 0)),
    findingsCount: Math.max(0, Math.floor(Number(input.findingsCount) || 0)),
    cvesCount: Math.max(0, Math.floor(Number(input.cvesCount) || 0)),
    provenance: input.provenance ?? 'engine-corroborated',
    sha256Digest,
    summary: input.summary,
    payload: input.payload,
    createdAt,
  };

  const backend = getActiveReportBackend();
  if (backend === 'supabase-rest') {
    const r = await sbFetch('sf_reports', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: JSON.stringify({
        id: record.id,
        org_id: record.orgId,
        created_by: record.createdBy,
        report_kind: record.reportKind,
        title: record.title,
        device_id: record.deviceId,
        firmware_id: record.firmwareId,
        severity: record.severity,
        risk_score: record.riskScore,
        findings_count: record.findingsCount,
        cves_count: record.cvesCount,
        provenance: record.provenance,
        sha256_digest: record.sha256Digest,
        summary: record.summary,
        payload: record.payload,
        created_at: record.createdAt,
      }),
    });
    if (!r.ok) {
      throw new Error(`Supabase insert failed (HTTP ${r.status})`);
    }
    const rows = (await r.json()) as Record<string, unknown>[];
    return { backend, report: rows[0] ? mapDbRow(rows[0]) : record };
  }

  if (backend === 'postgres' && pool) {
    await ensurePgTables();
    await pool.query(
      `INSERT INTO sf_reports (
         id, org_id, created_by, report_kind, title, device_id, firmware_id,
         severity, risk_score, findings_count, cves_count, provenance,
         sha256_digest, summary, payload, created_at
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15::jsonb,$16)`,
      [
        record.id,
        record.orgId,
        record.createdBy,
        record.reportKind,
        record.title,
        record.deviceId,
        record.firmwareId,
        record.severity,
        record.riskScore,
        record.findingsCount,
        record.cvesCount,
        record.provenance,
        record.sha256Digest,
        record.summary,
        JSON.stringify(record.payload),
        record.createdAt,
      ],
    );
    return { backend, report: record };
  }

  if (memoryReports.size >= MAX_MEMORY_REPORTS) {
    const oldestKey = memoryReports.keys().next().value;
    if (oldestKey) memoryReports.delete(oldestKey);
  }
  memoryReports.set(record.id, record);
  return { backend: 'memory', report: record };
}

export async function listReportRecords(orgId: string, limit = 50): Promise<{ backend: PersistenceBackendMode; reports: StoredReportRecord[] }> {
  const bounded = Math.min(100, Math.max(1, limit || 50));
  const backend = getActiveReportBackend();

  if (backend === 'supabase-rest') {
    const qs = new URLSearchParams({
      org_id: `eq.${orgId}`,
      order: 'created_at.desc',
      limit: String(bounded),
      select: '*',
    });
    const r = await sbFetch(`sf_reports?${qs.toString()}`);
    if (!r.ok) throw new Error(`Supabase query failed (HTTP ${r.status})`);
    const rows = (await r.json()) as Record<string, unknown>[];
    return { backend, reports: rows.map(mapDbRow) };
  }

  if (backend === 'postgres' && pool) {
    await ensurePgTables();
    const res = await pool.query(
      `SELECT * FROM sf_reports WHERE org_id = $1 ORDER BY created_at DESC LIMIT $2`,
      [orgId, bounded],
    );
    return { backend, reports: res.rows.map((row) => mapDbRow(row as Record<string, unknown>)) };
  }

  const list = [...memoryReports.values()]
    .filter((r) => r.orgId === orgId)
    .sort((a, b) => b.createdAt.localeCompare(a.createdAt))
    .slice(0, bounded);
  return { backend: 'memory', reports: list };
}

export async function getReportRecord(orgId: string, id: string): Promise<StoredReportRecord | null> {
  const backend = getActiveReportBackend();
  if (backend === 'supabase-rest') {
    const qs = new URLSearchParams({ id: `eq.${id}`, org_id: `eq.${orgId}`, limit: '1', select: '*' });
    const r = await sbFetch(`sf_reports?${qs.toString()}`);
    if (!r.ok) return null;
    const rows = (await r.json()) as Record<string, unknown>[];
    return rows[0] ? mapDbRow(rows[0]) : null;
  }

  if (backend === 'postgres' && pool) {
    await ensurePgTables();
    const res = await pool.query(`SELECT * FROM sf_reports WHERE id = $1 AND org_id = $2 LIMIT 1`, [id, orgId]);
    return res.rows[0] ? mapDbRow(res.rows[0] as Record<string, unknown>) : null;
  }

  const found = memoryReports.get(id);
  return found && found.orgId === orgId ? found : null;
}

export async function deleteReportRecord(orgId: string, id: string): Promise<boolean> {
  const backend = getActiveReportBackend();
  if (backend === 'supabase-rest') {
    const qs = new URLSearchParams({ id: `eq.${id}`, org_id: `eq.${orgId}` });
    const r = await sbFetch(`sf_reports?${qs.toString()}`, {
      method: 'DELETE',
      headers: { Prefer: 'return=representation' },
    });
    if (!r.ok) return false;
    const rows = (await r.json()) as Record<string, unknown>[];
    return rows.length > 0;
  }

  if (backend === 'postgres' && pool) {
    await ensurePgTables();
    const res = await pool.query(`DELETE FROM sf_reports WHERE id = $1 AND org_id = $2`, [id, orgId]);
    return (res.rowCount ?? 0) > 0;
  }

  const found = memoryReports.get(id);
  if (!found || found.orgId !== orgId) return false;
  memoryReports.delete(id);
  return true;
}

export function computeReportsAnalytics(reports: StoredReportRecord[]): ReportAnalyticsSummary {
  const bySeverity: Record<ReportSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const byKind: Record<string, number> = {};
  const byDay = new Map<string, { reports: number; sumRisk: number }>();

  let totalFindings = 0;
  let totalCves = 0;
  let sumRisk = 0;

  for (const r of reports) {
    bySeverity[r.severity] = (bySeverity[r.severity] ?? 0) + 1;
    byKind[r.reportKind] = (byKind[r.reportKind] ?? 0) + 1;
    totalFindings += r.findingsCount;
    totalCves += r.cvesCount;
    sumRisk += r.riskScore;
    const day = r.createdAt.slice(0, 10);
    const cur = byDay.get(day) ?? { reports: 0, sumRisk: 0 };
    cur.reports += 1;
    cur.sumRisk += r.riskScore;
    byDay.set(day, cur);
  }

  return {
    totalReports: reports.length,
    avgRiskScore: reports.length > 0 ? Math.round((sumRisk / reports.length) * 10) / 10 : 0,
    totalFindings,
    totalCves,
    bySeverity,
    byKind,
    daily: [...byDay.entries()]
      .sort(([a], [b]) => a.localeCompare(b))
      .slice(-14)
      .map(([day, val]) => ({
        day,
        reports: val.reports,
        avgRisk: Math.round((val.sumRisk / val.reports) * 10) / 10,
      })),
  };
}
