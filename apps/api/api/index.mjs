import { ensureSchemaReady } from '../dist/migrate.js';
import { app } from '../dist/app.js';

export default async function handler(req, res) {
  try {
    await ensureSchemaReady();
  } catch (err) {
    console.error('[vercel-api] schema initialization error:', err instanceof Error ? err.message : err);
    res.statusCode = 503;
    res.setHeader('Content-Type', 'application/json');
    res.end(JSON.stringify({ error: 'Database warming up — retry momentarily' }));
    return;
  }
  return app(req, res);
}
