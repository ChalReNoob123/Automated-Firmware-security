import jwt from 'jsonwebtoken';
import { Pool } from 'pg';
import dotenv from 'dotenv';

dotenv.config(); // module-load order: pool options must see .env before index.ts body runs

// Production: Postgres (packages/db/schema.sql). Dev without DATABASE_URL: in-memory stub
// so `turbo dev` works before infra is up. All queries go through this module so the
// swap is transparent.
function normalizeConnectionString(raw: string): string {
  if (!raw) return raw;
  try {
    const u = new URL(raw);
    const mode = (u.searchParams.get('sslmode') ?? '').toLowerCase();
    if ((mode === 'prefer' || mode === 'require' || mode === 'verify-ca') && !u.searchParams.has('uselibpqcompat')) {
      u.searchParams.set('uselibpqcompat', 'true');
    }
    return u.toString();
  } catch {
    return raw;
  }
}

const DATABASE_URL = normalizeConnectionString(process.env.DATABASE_URL ?? '');

// Managed Postgres (Supabase/Neon/Render) mandates TLS; localhost dev does not.
// rejectUnauthorized:false matches Supabase pooler certs (shared CA chain).
const needsTLS = DATABASE_URL !== '' && !/localhost|127\.0\.0\.1/.test(DATABASE_URL);

export const pool = DATABASE_URL
  ? new Pool({
      connectionString: DATABASE_URL,
      max: Number(process.env.PG_POOL_MAX ?? 15),
      idleTimeoutMillis: 15_000,
      connectionTimeoutMillis: 8_000,
      statement_timeout: 15_000,
      ...(needsTLS ? { ssl: { rejectUnauthorized: false } } : {}),
    })
  : null;

if (pool) {
  // Prevent Neon serverless connection drops/idle resets from crashing Node with unhandled 'error'.
  pool.on('error', (err) => {
    console.error('[pg-pool] idle client error:', err.message);
  });
}

type Row = Record<string, unknown>;
const mem: Record<string, Row[]> = { users: [], orgs: [], auth_audit: [], attestations: [], devices: [] };

export async function query<T extends Row = Row>(text: string, params: unknown[] = []): Promise<{ rows: T[] }> {
  if (pool) {
    const r = await pool.query(text, params as unknown[]);
    return { rows: r.rows as T[] };
  }
  // Minimal stub for local dev: support the INSERT/SELECT shapes used by auth + attestation routes
  if (/INSERT INTO auth_audit/i.test(text)) {
    mem.auth_audit.push({
      org_id: params[0],
      user_id: params[1],
      target_id: params[2],
      event: params[3],
      ip: params[4],
      created_at: new Date().toISOString(),
    } as Row);
    if (mem.auth_audit.length > 2000) {
      mem.auth_audit.splice(0, mem.auth_audit.length - 2000);
    }
    return { rows: [] };
  }
  if (/FROM auth_audit/i.test(text)) {
    const rows = [...mem.auth_audit]
      .sort((a, b) => String(b.created_at).localeCompare(String(a.created_at)))
      .slice(0, 100);
    return { rows: rows as T[] };
  }
  return { rows: [] };
}

export type SiemAuditRecord = {
  seq: number;
  event: string;
  severity: 'critical' | 'high' | 'medium' | 'info';
  orgId: string | null;
  userId: string | null;
  targetId: string | null;
  ip: string | null;
  at: string;
  prevHash: string;
  entryHash: string;
};

const SIEM_RING_MAX = 500;
const siemRing: SiemAuditRecord[] = [];
let siemSeq = 0;
let siemHeadHash = '0'.repeat(64);
const criticalListeners: ((rec: SiemAuditRecord) => void)[] = [];
const siemListeners: ((rec: SiemAuditRecord) => void)[] = [];

export function onCriticalSiemEvent(fn: (rec: SiemAuditRecord) => void) {
  criticalListeners.push(fn);
}

export function onSiemEvent(fn: (rec: SiemAuditRecord) => void): () => void {
  siemListeners.push(fn);
  return () => {
    const idx = siemListeners.indexOf(fn);
    if (idx >= 0) siemListeners.splice(idx, 1);
  };
}

function classifyEventSeverity(event: string): SiemAuditRecord['severity'] {
  if (/reuse_detected|rejected-tampered|rejected-backdoor|critical|bomb|breach/i.test(event)) return 'critical';
  if (/locked|grind_blocked|rejected-downgrade|2fa_failed|password_change_failed|pentest_exposure/i.test(event)) return 'high';
  if (/failed|rate_limited|revoked|anomaly/i.test(event)) return 'medium';
  return 'info';
}

const SIEM_CHAIN_KEY =
  process.env.SIEM_CHAIN_SECRET ||
  process.env.JWT_SECRET ||
  process.env.SESSION_SECRET ||
  'sentinelforge-dev-siem-integrity-key';

export function hashSiemEntry(entry: Omit<SiemAuditRecord, 'seq' | 'entryHash'>): string {
  const token = jwt.sign(
    {
      e: entry.event,
      s: entry.severity,
      o: entry.orgId,
      u: entry.userId,
      t: entry.targetId,
      i: entry.ip,
      a: entry.at,
      p: entry.prevHash,
    },
    SIEM_CHAIN_KEY,
    { algorithm: 'HS256', noTimestamp: true }
  );
  const sig = token.split('.')[2] ?? '';
  return Buffer.from(sig, 'base64url').toString('hex');
}

export function getSiemEvents(orgId?: string, limit = 100): SiemAuditRecord[] {
  const filtered = orgId ? siemRing.filter((e) => e.orgId === orgId) : siemRing;
  return filtered.slice(-Math.max(1, Math.min(limit, SIEM_RING_MAX))).reverse();
}

export async function getSiemEventsAsync(orgId?: string, limit = 100): Promise<SiemAuditRecord[]> {
  const cap = Math.max(1, Math.min(limit, SIEM_RING_MAX));
  if (pool) {
    try {
      const r = orgId
        ? await pool.query(
            `SELECT seq, org_id, user_id, target_id, event, severity, host(ip) AS ip, prev_hash, entry_hash, created_at
             FROM siem_events WHERE org_id=$1 ORDER BY seq DESC LIMIT $2`,
            [orgId, cap]
          )
        : await pool.query(
            `SELECT seq, org_id, user_id, target_id, event, severity, host(ip) AS ip, prev_hash, entry_hash, created_at
             FROM siem_events ORDER BY seq DESC LIMIT $1`,
            [cap]
          );
      return r.rows.map((row) => ({
        seq: Number(row.seq),
        event: String(row.event),
        severity: row.severity as SiemAuditRecord['severity'],
        orgId: (row.org_id as string | null) ?? null,
        userId: (row.user_id as string | null) ?? null,
        targetId: (row.target_id as string | null) ?? null,
        ip: (row.ip as string | null) ?? null,
        at: new Date(row.created_at as string | Date).toISOString(),
        prevHash: String(row.prev_hash),
        entryHash: String(row.entry_hash),
      }));
    } catch {
      /* fallback to in-memory ring when table isn't migrated yet */
    }
  }
  return getSiemEvents(orgId, cap);
}

export function verifyAuditChain(): { intact: boolean; checked: number; brokenAtSeq?: number } {
  for (let i = 0; i < siemRing.length; i++) {
    const cur = siemRing[i];
    const expected = hashSiemEntry({
      event: cur.event,
      severity: cur.severity,
      orgId: cur.orgId,
      userId: cur.userId,
      targetId: cur.targetId,
      ip: cur.ip,
      at: cur.at,
      prevHash: cur.prevHash,
    });
    if (expected !== cur.entryHash) return { intact: false, checked: i + 1, brokenAtSeq: cur.seq };
    if (i > 0 && cur.prevHash !== siemRing[i - 1].entryHash) return { intact: false, checked: i + 1, brokenAtSeq: cur.seq };
  }
  return { intact: true, checked: siemRing.length };
}

export interface SiemChainRow {
  seq: number;
  orgId: string | null;
  userId: string | null;
  targetId: string | null;
  event: string;
  severity: SiemAuditRecord['severity'];
  ip: string | null;
  at: string;
  prevHash: string;
  entryHash: string;
}

// Verify an ordered audit chain supplied in keyset-paginated batches. The chain
// may be longer than any single page — the previous batch's tail hash is carried
// forward so a break or rewrite across a page boundary is still detected.
export async function verifySiemRowBatches(
  fetchBatch: (afterSeq: number, limit: number) => Promise<SiemChainRow[]>,
  limit = 1000
): Promise<{ intact: boolean; checked: number; brokenAtSeq?: number }> {
  const pageSize = Math.max(1, limit);
  let checked = 0;
  let afterSeq = 0;
  let prevEntryHash: string | null = null;
  for (;;) {
    const rows = await fetchBatch(afterSeq, pageSize);
    for (let i = 0; i < rows.length; i++) {
      if (checked > 0 && checked % 64 === 0) {
        await new Promise<void>((r) => setImmediate(r));
      }
      const row = rows[i];
      const expected = hashSiemEntry({
        event: row.event,
        severity: row.severity,
        orgId: row.orgId,
        userId: row.userId,
        targetId: row.targetId,
        ip: row.ip,
        at: row.at,
        prevHash: row.prevHash,
      });
      if (expected !== row.entryHash || (prevEntryHash !== null && row.prevHash !== prevEntryHash)) {
        return { intact: false, checked: checked + 1, brokenAtSeq: row.seq };
      }
      prevEntryHash = row.entryHash;
      checked++;
    }
    if (rows.length < pageSize) break;
    const lastSeq = rows[rows.length - 1].seq;
    if (lastSeq <= afterSeq) break;
    afterSeq = lastSeq;
  }
  return { intact: true, checked };
}

let verifyChainCache: { val: { intact: boolean; checked: number; brokenAtSeq?: number }; expiresAt: number } | null = null;

export async function verifyAuditChainAsync(): Promise<{ intact: boolean; checked: number; brokenAtSeq?: number }> {
  const now = Date.now();
  if (verifyChainCache && now < verifyChainCache.expiresAt) {
    return verifyChainCache.val;
  }
  let res: { intact: boolean; checked: number; brokenAtSeq?: number };
  if (pool) {
    try {
      const db = pool;
      res = await verifySiemRowBatches(async (afterSeq, limit) => {
        const r = await db.query(
          `SELECT seq, org_id, user_id, target_id, event, severity, host(ip) AS ip, prev_hash, entry_hash, created_at
           FROM siem_events WHERE seq > $1 ORDER BY seq ASC LIMIT $2`,
          [afterSeq, limit]
        );
        return r.rows.map((row) => ({
          seq: Number(row.seq),
          orgId: (row.org_id as string | null) ?? null,
          userId: (row.user_id as string | null) ?? null,
          targetId: (row.target_id as string | null) ?? null,
          event: String(row.event),
          severity: row.severity as SiemAuditRecord['severity'],
          ip: (row.ip as string | null) ?? null,
          at: new Date(row.created_at as string | Date).toISOString(),
          prevHash: String(row.prev_hash),
          entryHash: String(row.entry_hash),
        }));
      }, 1000);
      verifyChainCache = { val: res, expiresAt: Date.now() + 3000 };
      return res;
    } catch {
      /* fallback when table isn't migrated */
    }
  }
  res = verifyAuditChain();
  verifyChainCache = { val: res, expiresAt: Date.now() + 3000 };
  return res;
}

let auditChainLock: Promise<void> = Promise.resolve();

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const isUuid = (v?: string | null): v is string => typeof v === 'string' && UUID_RE.test(v);

export async function audit(event: string, meta: { orgId?: string; userId?: string; targetId?: string; ip?: string }) {
  verifyChainCache = null;
  let release!: () => void;
  const prevLock = auditChainLock;
  auditChainLock = new Promise<void>((r) => (release = r));
  await prevLock;
  try {
    const at = new Date().toISOString();
    const severity = classifyEventSeverity(event);
    let record: SiemAuditRecord;

    if (pool) {
      const orgParam = isUuid(meta.orgId) ? meta.orgId : null;
      const userParam = isUuid(meta.userId) ? meta.userId : null;
      const targetUserParam = isUuid(meta.targetId) ? meta.targetId : null;
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(73910421)');
        let siemAvailable = true;
        try {
          await client.query('SAVEPOINT sp_siem_head');
          const head = await client.query(`SELECT entry_hash FROM siem_events ORDER BY seq DESC LIMIT 1`);
          await client.query('RELEASE SAVEPOINT sp_siem_head');
          if (head.rows[0]?.entry_hash) siemHeadHash = String(head.rows[0].entry_hash);
        } catch {
          await client.query('ROLLBACK TO SAVEPOINT sp_siem_head').catch(() => undefined);
          siemAvailable = false;
        }
        const seq = ++siemSeq;
        const base: Omit<SiemAuditRecord, 'entryHash'> = {
          seq,
          event,
          severity,
          orgId: orgParam,
          userId: userParam,
          targetId: meta.targetId ?? null,
          ip: meta.ip ?? null,
          at,
          prevHash: siemHeadHash,
        };
        const entryHash = hashSiemEntry(base);
        siemHeadHash = entryHash;
        record = { ...base, entryHash };
        await client.query(
          `INSERT INTO auth_audit (org_id, user_id, target_id, event, ip)
           VALUES ($1, (SELECT id FROM users WHERE id=$2::uuid), (SELECT id FROM users WHERE id=$3::uuid), $4, $5)`,
          [orgParam, userParam, targetUserParam, event, meta.ip ?? null]
        );
        if (siemAvailable) {
          try {
            await client.query('SAVEPOINT sp_siem_insert');
            await client.query(
              `INSERT INTO siem_events (org_id, user_id, target_id, event, severity, ip, prev_hash, entry_hash, created_at)
               VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
              [orgParam, userParam, meta.targetId ?? null, event, severity, meta.ip ?? null, record.prevHash, record.entryHash, at]
            );
            await client.query('RELEASE SAVEPOINT sp_siem_insert');
          } catch {
            await client.query('ROLLBACK TO SAVEPOINT sp_siem_insert').catch(() => undefined);
          }
        }
        await client.query('COMMIT');
      } catch (txErr) {
        await client.query('ROLLBACK').catch(() => undefined);
        throw txErr;
      } finally {
        client.release();
      }
    } else {
      const seq = ++siemSeq;
      const base: Omit<SiemAuditRecord, 'entryHash'> = {
        seq,
        event,
        severity,
        orgId: meta.orgId ?? null,
        userId: meta.userId ?? null,
        targetId: meta.targetId ?? null,
        ip: meta.ip ?? null,
        at,
        prevHash: siemHeadHash,
      };
      const entryHash = hashSiemEntry(base);
      siemHeadHash = entryHash;
      record = { ...base, entryHash };
      await query(`INSERT INTO auth_audit (org_id, user_id, target_id, event, ip) VALUES ($1,$2,$3,$4,$5)`, [
        meta.orgId ?? null,
        meta.userId ?? null,
        meta.targetId ?? null,
        event,
        meta.ip ?? null,
      ]);
    }
    siemRing.push(record);
    if (siemRing.length > SIEM_RING_MAX) siemRing.shift();
    for (const fn of siemListeners) {
      try {
        fn(record);
      } catch {
        /* live stream listener failure never blocks audit */
      }
    }
    if (record.severity === 'critical') {
      for (const fn of criticalListeners) {
        try {
          fn(record);
        } catch {
          /* listener failure never blocks audit */
        }
      }
    }
    // Audit shipping: best-effort POST to AUDIT_WEBHOOK / SIEM_WEBHOOK_URL (SIEM/Slack/etc).
    // Fire-and-forget with a short timeout — shipping never blocks auth flows.
    const hooks = [process.env.AUDIT_WEBHOOK, process.env.SIEM_WEBHOOK_URL].filter((u): u is string => !!u);
    for (const hook of hooks) {
      void fetch(hook, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: AbortSignal.timeout(5000),
        body: JSON.stringify({
          cefVersion: 0,
          vendor: 'SentinelForge',
          product: 'FirmwareSecurityAPI',
          ...record,
        }),
      }).catch(() => undefined);
    }
  } finally {
    release();
  }
}
