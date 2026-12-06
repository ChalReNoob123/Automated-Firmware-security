import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const scriptDir = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(scriptDir, '../../..');
const apiRoot = path.join(repoRoot, 'apps/api');

const workspaceBuilds = [
  'apps/workers',
  'packages/graph-service',
  'packages/mcp-servers',
  'apps/api',
];

for (const workspace of workspaceBuilds) {
  execFileSync(npmCmd, ['--prefix', workspace, 'run', 'build'], {
    cwd: repoRoot,
    stdio: 'inherit',
  });
}

// Copy SQL migration files alongside compiled API output so Vercel serverless
// bundling includes them even when Root Directory is apps/api.
const srcDbDir = path.join(repoRoot, 'packages/db');
const destDbDir = path.join(apiRoot, 'dist/db');
fs.mkdirSync(destDbDir, { recursive: true });
for (const entry of fs.readdirSync(srcDbDir)) {
  if (entry.endsWith('.sql')) {
    fs.copyFileSync(path.join(srcDbDir, entry), path.join(destDbDir, entry));
  }
}

execFileSync(process.execPath, ['apps/api/scripts/migrate-prod.mjs'], {
  cwd: repoRoot,
  stdio: 'inherit',
});

// Vercel requires a non-empty static output directory when framework is null and a
// custom buildCommand runs; robots.txt keeps static output valid without colliding
// with API routes (rewrites handle /, /health, /ready, and /v1/*).
const publicDir = path.join(apiRoot, 'public');
fs.mkdirSync(publicDir, { recursive: true });
fs.writeFileSync(path.join(publicDir, 'robots.txt'), 'User-agent: *\nDisallow: /\n', 'utf8');
