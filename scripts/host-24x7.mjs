// SentinelForge 24/7 Supervised Stack (PostgreSQL + API + Next.js Web)
// Usage:
//   node scripts/host-24x7.mjs [--rebuild] [--no-build]
import { randomBytes } from 'node:crypto';
import { execFileSync, spawn } from 'node:child_process';
import { appendFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { createConnection } from 'node:net';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import pg from 'pg';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const args = new Set(process.argv.slice(2));
const forceRebuild = args.has('--rebuild');
const skipBuild = args.has('--no-build');

const logsDir = join(root, 'logs');
mkdirSync(logsDir, { recursive: true });
const supervisorLog = join(logsDir, 'host-24x7.log');

function log(msg) {
  const line = `[${new Date().toISOString()}] ${msg}`;
  console.log(line);
  try {
    appendFileSync(supervisorLog, `${line}\n`, 'utf8');
  } catch {
    /* ignore log write failure */
  }
}

function parseEnvFile(filePath) {
  const out = {};
  if (!existsSync(filePath)) return out;
  for (const raw of readFileSync(filePath, 'utf8').split(/\r?\n/)) {
    const line = raw.trim();
    if (!line || line.startsWith('#')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const k = line.slice(0, eq).trim();
    const v = line.slice(eq + 1).trim();
    out[k] = v;
  }
  return out;
}

function writeEnvFile(filePath, kv) {
  const orderedKeys = Object.keys(kv);
  const body = orderedKeys.map((k) => `${k}=${kv[k]}`).join('\n') + '\n';
  writeFileSync(filePath, body, { encoding: 'utf8', mode: 0o600 });
}

function isPortOpen(port, host = '127.0.0.1') {
  return new Promise((resolvePort) => {
    const sock = createConnection({ port, host });
    const done = (up) => {
      sock.destroy();
      resolvePort(up);
    };
    sock.setTimeout(800);
    sock.once('connect', () => done(true));
    sock.once('timeout', () => done(false));
    sock.once('error', () => done(false));
  });
}

function runNpm(prefixRel, script, env) {
  const npmCmd = process.platform === 'win32' ? 'npm.cmd' : 'npm';
  log(`Running ${npmCmd} --prefix ${prefixRel} run ${script}`);
  execFileSync(npmCmd, ['--prefix', prefixRel, 'run', script], {
    cwd: root,
    env,
    stdio: 'inherit',
    shell: process.platform === 'win32',
  });
}

async function ensurePersistentDatabase(env) {
  // Respect an explicitly supplied remote/managed database URL.
  if (process.env.SF_EXTERNAL_DATABASE_URL?.trim()) {
    log('Using SF_EXTERNAL_DATABASE_URL for persistent storage');
    return { url: process.env.SF_EXTERNAL_DATABASE_URL.trim(), stop: async () => undefined };
  }

  const pgPort = Number(env.PG_PORT || 5432);
  const pgPass = env.SF_PG_PASSWORD;
  const pgDir = join(root, '.pgdata', 'postgres');
  mkdirSync(dirname(pgDir), { recursive: true });

  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const server = new EmbeddedPostgres({
    databaseDir: pgDir,
    user: 'postgres',
    password: pgPass,
    port: pgPort,
    persistent: true,
    autoRehydrateSymlinks: true,
    onLog: (m) => {
      const s = String(m).trim();
      if (s) log(`[pg] ${s}`);
    },
    onError: (m) => {
      const s = String(m).trim();
      if (s) log(`[pg:err] ${s}`);
    },
  });

  const pgVersionFile = join(pgDir, 'PG_VERSION');
  if (!existsSync(pgVersionFile)) {
    log(`Initializing persistent PostgreSQL cluster at ${pgDir}`);
    await server.initialise();
  }

  try {
    await server.start();
  } catch (err) {
    const pidFile = join(pgDir, 'postmaster.pid');
    const portBusy = await isPortOpen(pgPort);
    if (!portBusy && existsSync(pidFile)) {
      log('Removing stale postmaster.pid after ungraceful shutdown and retrying start...');
      rmSync(pidFile, { force: true });
      await server.start();
    } else {
      throw err;
    }
  }

  // Ensure application database exists (UTF8/template0 on Windows)
  const adminClient = server.getPgClient();
  await adminClient.connect();
  try {
    const res = await adminClient.query(`SELECT 1 FROM pg_database WHERE datname = 'sentinelforge'`);
    if (res.rowCount === 0) {
      log('Creating database sentinelforge (UTF8/template0)');
      await adminClient.query(`CREATE DATABASE sentinelforge ENCODING 'UTF8' TEMPLATE template0`);
    }
  } finally {
    await adminClient.end();
  }

  const dbUrl = `postgresql://postgres:${pgPass}@127.0.0.1:${pgPort}/sentinelforge`;
  const appClient = new pg.Client({ connectionString: dbUrl });
  await appClient.connect();
  try {
    await appClient.query(`
      CREATE TABLE IF NOT EXISTS _sf_migrations (
        id TEXT PRIMARY KEY,
        applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
      );
    `);
    const dbDir = join(root, 'packages', 'db');
    const migrations = readdirSync(dbDir)
      .filter((f) => /^migrate-\d+\.sql$/.test(f))
      .sort();
    const files = ['schema.sql', ...migrations];
    const appliedRes = await appClient.query('SELECT id FROM _sf_migrations');
    const applied = new Set(appliedRes.rows.map((r) => String(r.id)));
    for (const file of files) {
      if (applied.has(file)) continue;
      const sql = readFileSync(join(dbDir, file), 'utf8');
      log(`Applying database schema/migration: ${file}`);
      await appClient.query(sql);
      await appClient.query('INSERT INTO _sf_migrations (id) VALUES ($1) ON CONFLICT (id) DO NOTHING', [file]);
    }
    const counts = await appClient.query(`
      SELECT
        (SELECT count(*)::int FROM users) AS users,
        (SELECT count(*)::int FROM orgs) AS orgs,
        (SELECT count(*)::int FROM devices) AS devices,
        (SELECT count(*)::int FROM findings) AS findings
    `);
    const row = counts.rows[0];
    log(`PostgreSQL ready (users=${row.users}, orgs=${row.orgs}, devices=${row.devices}, findings=${row.findings})`);
  } finally {
    await appClient.end();
  }

  return {
    url: dbUrl,
    stop: async () => {
      await server.stop().catch(() => undefined);
    },
  };
}

function buildIfNeeded(env) {
  if (skipBuild) return;
  const apiEntry = join(root, 'apps', 'api', 'dist', 'index.js');
  const workersEntry = join(root, 'apps', 'workers', 'dist', 'index.js');
  const graphEntry = join(root, 'packages', 'graph-service', 'dist', 'index.js');
  const mcpEntry = join(root, 'packages', 'mcp-servers', 'dist', 'index.js');

  if (forceRebuild || !existsSync(workersEntry)) runNpm('apps/workers', 'build', env);
  if (forceRebuild || !existsSync(graphEntry)) runNpm('packages/graph-service', 'build', env);
  if (forceRebuild || !existsSync(mcpEntry)) runNpm('packages/mcp-servers', 'build', env);
  if (forceRebuild || !existsSync(apiEntry)) runNpm('apps/api', 'build', env);

  const webBuildId = join(root, 'apps', 'web', '.next', 'BUILD_ID');
  const bakedMarker = join(root, 'apps', 'web', '.next', 'sf-api-url.txt');
  const bakedUrl = existsSync(bakedMarker) ? readFileSync(bakedMarker, 'utf8').trim() : '';
  if (forceRebuild || !existsSync(webBuildId) || bakedUrl !== env.NEXT_PUBLIC_API_URL) {
    runNpm('apps/web', 'build', env);
    mkdirSync(dirname(bakedMarker), { recursive: true });
    writeFileSync(bakedMarker, env.NEXT_PUBLIC_API_URL, 'utf8');
  }
}

async function probeHttp(url) {
  try {
    const r = await fetch(url, { signal: AbortSignal.timeout(4000) });
    return r.ok;
  } catch {
    return false;
  }
}

async function main() {
  const envPath = join(root, '.env');
  const existing = parseEnvFile(envPath);
  const apiPort = process.env.API_PORT || existing.API_PORT || '4001';
  const webPort = process.env.WEB_PORT || existing.WEB_PORT || '3006';
  const publicApi = process.env.PUBLIC_API_URL || existing.PUBLIC_API_URL || `http://localhost:${apiPort}`;
  const publicWeb = process.env.PUBLIC_WEB_URL || existing.PUBLIC_WEB_URL || `http://localhost:${webPort}`;

  const mergedEnvFile = {
    ...existing,
    API_PORT: apiPort,
    WEB_PORT: webPort,
    PG_PORT: existing.PG_PORT || '5432',
    SF_PG_PASSWORD: existing.SF_PG_PASSWORD || randomBytes(18).toString('base64url'),
    JWT_SECRET: existing.JWT_SECRET || randomBytes(32).toString('base64url'),
    JWT_REFRESH_SECRET: existing.JWT_REFRESH_SECRET || randomBytes(32).toString('base64url'),
    FIRMWARE_ENC_KEY: existing.FIRMWARE_ENC_KEY || randomBytes(32).toString('hex'),
    PUBLIC_API_URL: publicApi,
    NEXT_PUBLIC_API_URL: existing.NEXT_PUBLIC_API_URL || publicApi,
    PUBLIC_WEB_URL: publicWeb,
  };

  const db = await ensurePersistentDatabase(mergedEnvFile);
  mergedEnvFile.DATABASE_URL = process.env.SF_EXTERNAL_DATABASE_URL?.trim() || db.url;
  writeEnvFile(envPath, mergedEnvFile);
  log('Synchronized .env with persistent PostgreSQL and runtime secrets');

  const runtimeEnv = {
    ...process.env,
    ...mergedEnvFile,
    NODE_ENV: process.env.NODE_ENV || 'production',
  };

  buildIfNeeded(runtimeEnv);

  const procs = { api: null, web: null };
  let shuttingDown = false;

  const supervise = (name, cmdArgs, cwd) => {
    let failures = 0;
    const launch = () => {
      if (shuttingDown) return;
      log(`Starting ${name} (${cmdArgs.join(' ')})`);
      const child = spawn(process.execPath, cmdArgs, {
        cwd,
        env: runtimeEnv,
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      procs[name] = child;
      child.stdout?.on('data', (d) => process.stdout.write(`[${name}] ${d}`));
      child.stderr?.on('data', (d) => process.stderr.write(`[${name}] ${d}`));
      child.on('exit', (code, signal) => {
        if (shuttingDown) return;
        failures += 1;
        const delayMs = Math.min(30_000, 1500 * Math.pow(1.5, Math.min(failures, 6)));
        log(`${name} exited (code=${code}, signal=${signal}) — restarting in ${Math.round(delayMs)}ms`);
        setTimeout(() => {
          failures = Math.max(0, failures - 1);
          launch();
        }, delayMs).unref();
      });
    };
    launch();
  };

  supervise('api', ['apps/api/dist/index.js'], root);
  supervise('web', ['../../node_modules/next/dist/bin/next', 'start', '--port', String(webPort)], join(root, 'apps', 'web'));

  // 24/7 health watchdog: restart hung services after 3 failed health probes.
  const missed = { api: 0, web: 0 };
  const watchdog = setInterval(async () => {
    if (shuttingDown) return;
    const apiOk = await probeHttp(`http://127.0.0.1:${apiPort}/health`);
    const webOk = await probeHttp(`http://127.0.0.1:${webPort}/login`);
    missed.api = apiOk ? 0 : missed.api + 1;
    missed.web = webOk ? 0 : missed.web + 1;
    if (missed.api >= 3 && procs.api) {
      log('Watchdog: API failed 3 health probes — recycling API process');
      missed.api = 0;
      procs.api.kill('SIGTERM');
    }
    if (missed.web >= 3 && procs.web) {
      log('Watchdog: Web failed 3 health probes — recycling Web process');
      missed.web = 0;
      procs.web.kill('SIGTERM');
    }
  }, 30_000);
  watchdog.unref();

  log(`24/7 stack active -> Web: ${publicWeb} | API: ${publicApi} | Postgres: 127.0.0.1:${mergedEnvFile.PG_PORT}/sentinelforge`);

  const shutdown = async (signal) => {
    if (shuttingDown) return;
    shuttingDown = true;
    clearInterval(watchdog);
    log(`Shutting down 24/7 stack (${signal})...`);
    procs.web?.kill('SIGTERM');
    procs.api?.kill('SIGTERM');
    await new Promise((r) => setTimeout(r, 1500));
    await db.stop();
    process.exit(0);
  };

  process.on('SIGINT', () => void shutdown('SIGINT'));
  process.on('SIGTERM', () => void shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error('[host-24x7] fatal error:', err);
  process.exit(1);
});
