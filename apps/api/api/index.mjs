import { ensureSchemaReady } from '../dist/migrate.js';
import { app } from '../dist/app.js';

export default async function handler(req, res) {
  await ensureSchemaReady();
  return app(req, res);
}
