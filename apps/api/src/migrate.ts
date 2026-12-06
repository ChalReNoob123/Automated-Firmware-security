import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { pool } from './db.js';

let schemaReadyPromise: Promise<void> | null = null;

function resolveDbDir(): string | null {
  const here = dirname(fileURLToPath(import.meta.url));
  const candidates = [
    resolve(here, './db'),
    resolve(here, '../../../packages/db'),
    resolve(here, '../../packages/db'),
    resolve(process.cwd(), 'packages/db'),
    resolve(process.cwd(), '../../packages/db'),
  ];
  return candidates.find((dir) => existsSync(join(dir, 'schema.sql'))) ?? null;
}

/**
 * Applies idempotent PostgreSQL schema and numbered migrations from packages/db once per process.
 */
export async function ensureSchemaReady(): Promise<void> {
  if (!pool) return;
  if (schemaReadyPromise) return schemaReadyPromise;

  schemaReadyPromise = (async () => {
    const dbDir = resolveDbDir();
    if (!dbDir) return;

    const migrations = readdirSync(dbDir)
      .filter((f) => /^migrate-\d+\.sql$/.test(f))
      .sort();
    const files = ['schema.sql', ...migrations];

    const reg = await pool.query<{ t: string | null }>("SELECT to_regclass('public._sf_migrations')::text AS t");
    if (reg.rows[0]?.t) {
      const appliedRes = await pool.query<{ id: string }>('SELECT id FROM _sf_migrations');
      const applied = new Set(appliedRes.rows.map((r) => String(r.id)));
      if (files.every((file) => applied.has(file))) return;
    }

    const client = await pool.connect();
    try {
      // Advisory lock avoids parallel serverless cold starts racing CREATE TABLE / DDL statements.
      await client.query('SELECT pg_advisory_lock(73910421)');
      await client.query(`
        CREATE TABLE IF NOT EXISTS _sf_migrations (
          id TEXT PRIMARY KEY,
          applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
      `);
      const recheck = await client.query<{ id: string }>('SELECT id FROM _sf_migrations');
      const done = new Set(recheck.rows.map((r) => String(r.id)));
      for (const file of files) {
        if (done.has(file)) continue;
        const sql = readFileSync(join(dbDir, file), 'utf8');
        await client.query(sql);
        await client.query('INSERT INTO _sf_migrations (id) VALUES ($1) ON CONFLICT (id) DO NOTHING', [file]);
      }
    } finally {
      await client.query('SELECT pg_advisory_unlock(73910421)').catch(() => undefined);
      client.release();
    }
  })().catch((err) => {
    schemaReadyPromise = null;
    throw err;
  });

  return schemaReadyPromise;
}
