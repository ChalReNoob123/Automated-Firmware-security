import { ensureSchemaReady } from '../dist/migrate.js';
import { pool } from '../dist/db.js';

if (!process.env.DATABASE_URL?.trim()) {
  console.log('[migrate-prod] DATABASE_URL not set; skipping database migration.');
  process.exit(0);
}

try {
  await ensureSchemaReady();
  console.log('[migrate-prod] PostgreSQL schema and migrations verified.');
} finally {
  await pool?.end().catch(() => undefined);
}
