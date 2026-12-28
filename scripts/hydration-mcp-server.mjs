#!/usr/bin/env node
/**
 * SentinelForge Webpage Hydration MCP Server (stdio JSON-RPC 2.0, zero extra deps).
 * Connects to any live SentinelForge / Next.js page over headless Edge/Chrome CDP
 * and inspects/controls `window.__SF_HYDRATION__` v3.0.
 *
 * Usage in MCP client config:
 *   { "command": "node", "args": ["scripts/hydration-mcp-server.mjs"] }
 */
import http from 'node:http';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

const PROTOCOL_VERSION = '2024-11-05';
const CANDIDATE_BROWSERS = [
  process.env.CHROME_PATH,
  'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
].filter(Boolean);

function findBrowser() {
  for (const bin of CANDIDATE_BROWSERS) {
    if (bin && fs.existsSync(bin)) return bin;
  }
  return null;
}

function getJson(url) {
  return new Promise((resolve, reject) => {
    http.get(url, (res) => {
      let body = '';
      res.on('data', (c) => (body += c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(body));
        } catch (err) {
          reject(err);
        }
      });
    }).on('error', reject);
  });
}

async function waitForCdp(port, tries = 30) {
  for (let i = 0; i < tries; i++) {
    try {
      const list = await getJson(`http://127.0.0.1:${port}/json/list`);
      const page = Array.isArray(list) ? list.find((t) => t.type === 'page') : null;
      if (page?.webSocketDebuggerUrl) return page;
    } catch {
      /* retry until browser listens */
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  throw new Error('Browser CDP endpoint timed out');
}

function isAllowedTargetUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    return true;
  } catch {
    return false;
  }
}

async function runWithPage(url, fn) {
  if (!isAllowedTargetUrl(url)) {
    throw new Error('Target URL must use http:// or https://');
  }
  const browserPath = findBrowser();
  if (!browserPath) {
    throw new Error('No Chromium/Edge binary found; set CHROME_PATH env var.');
  }
  const port = 9300 + Math.floor(Math.random() * 400);
  const userDataDir = path.join(process.env.TEMP || '/tmp', `sf-hydr-mcp-${Date.now()}-${Math.floor(Math.random() * 1000)}`);
  fs.mkdirSync(userDataDir, { recursive: true });
  const proc = spawn(
    browserPath,
    [
      `--remote-debugging-port=${port}`,
      `--user-data-dir=${userDataDir}`,
      '--headless=new',
      '--window-size=1440,900',
      '--enable-webgl',
      '--use-gl=angle',
      '--use-angle=swiftshader-webgl',
      '--enable-unsafe-swiftshader',
      '--ignore-gpu-blocklist',
      '--no-first-run',
      'about:blank',
    ],
    { stdio: 'ignore' },
  );

  let ws;
  const pending = new Map();
  let nextId = 0;
  const hydrationWarnings = [];
  const exceptions = [];

  try {
    const page = await waitForCdp(port);
    ws = new WebSocket(page.webSocketDebuggerUrl);
    await new Promise((resolve, reject) => {
      ws.addEventListener('open', resolve, { once: true });
      ws.addEventListener('error', reject, { once: true });
    });
    ws.addEventListener('message', (evt) => {
      const msg = JSON.parse(String(evt.data));
      if (msg.id && pending.has(msg.id)) {
        const { resolve, reject } = pending.get(msg.id);
        pending.delete(msg.id);
        if (msg.error) reject(new Error(msg.error.message));
        else resolve(msg.result);
      } else if (msg.method === 'Runtime.consoleAPICalled') {
        const txt = (msg.params.args || []).map((a) => a.value ?? a.description ?? '').join(' ');
        if (/hydrat|mismatch/i.test(txt)) hydrationWarnings.push(txt.slice(0, 300));
      } else if (msg.method === 'Runtime.exceptionThrown') {
        exceptions.push(String(msg.params.exceptionDetails?.exception?.description || msg.params.exceptionDetails?.text || '').slice(0, 300));
      }
    });

    const send = (method, params = {}) => {
      const id = ++nextId;
      ws.send(JSON.stringify({ id, method, params }));
      return new Promise((resolve, reject) => pending.set(id, { resolve, reject }));
    };

    await send('Page.enable');
    await send('Runtime.enable');
    await send('Page.navigate', { url });
    await new Promise((r) => setTimeout(r, 1800));
    return await fn(send, hydrationWarnings, exceptions);
  } finally {
    try { ws?.close(); } catch {}
    try { proc.kill('SIGKILL'); } catch {}
    try { fs.rmSync(userDataDir, { recursive: true, force: true }); } catch {}
  }
}

const TOOLS = [
  {
    name: 'inspect_hydration',
    description: 'Inspects a live SentinelForge webpage via headless Chromium CDP and returns Dynamic Hydration Engine v3 snapshot, Web Vitals, score grade, active elements, and React hydration warnings.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target http(s) URL to inspect (e.g. http://127.0.0.1:3006/reports)' },
      },
      required: ['url'],
    },
  },
  {
    name: 'audit_hydration_tiers',
    description: 'Evaluates ultra, balanced, and saver hydration tiers live on a SentinelForge URL and compares particle budgets, CSS backdrop blur tokens, scores, and latency.',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: 'Target http(s) URL to benchmark' },
      },
      required: ['url'],
    },
  },
];

async function handleToolCall(name, args) {
  if (name === 'inspect_hydration') {
    const url = String(args?.url ?? '');
    return runWithPage(url, async (send, hydrationWarnings, exceptions) => {
      const res = await send('Runtime.evaluate', {
        returnByValue: true,
        expression: `(() => {
          const api = window.__SF_HYDRATION__;
          if (!api) return { available: false, title: document.title };
          const glass = document.querySelector('.sf-glass');
          return {
            available: true,
            version: api.version,
            report: api.exportReport ? api.exportReport() : { snapshot: api.getSnapshot(), elements: api.getElements() },
            rootTier: document.documentElement.dataset.sfHydrationTier || null,
            rootBlur: getComputedStyle(document.documentElement).getPropertyValue('--sf-hydration-blur').trim() || null,
            computedGlassBackdrop: glass ? getComputedStyle(glass).backdropFilter : null,
          };
        })()`,
      });
      return {
        url,
        ...(res.result?.value ?? {}),
        hydrationWarnings,
        exceptions,
      };
    });
  }

  if (name === 'audit_hydration_tiers') {
    const url = String(args?.url ?? '');
    return runWithPage(url, async (send, hydrationWarnings, exceptions) => {
      const res = await send('Runtime.evaluate', {
        returnByValue: true,
        expression: `(() => {
          const api = window.__SF_HYDRATION__;
          if (!api) return { available: false };
          const tiers = ['ultra', 'balanced', 'saver'];
          const comparison = {};
          for (const t of tiers) {
            api.setTierOverride(t);
            const snap = api.getSnapshot();
            comparison[t] = {
              score: snap.score,
              grade: snap.grade,
              particles: snap.budgets.particleCount,
              glassBlurPx: snap.budgets.glassBlurPx,
              revealDurationMs: snap.budgets.revealDurationMs,
              rootMargin: snap.budgets.rootMargin,
              maxPerFrame: snap.budgets.maxPerFrame,
              computedBlurVar: getComputedStyle(document.documentElement).getPropertyValue('--sf-hydration-blur').trim(),
            };
          }
          api.setTierOverride('auto');
          return { available: true, version: api.version, comparison };
        })()`,
      });
      return {
        url,
        ...(res.result?.value ?? {}),
        hydrationWarnings,
        exceptions,
      };
    });
  }

  throw new Error(`Unknown tool: ${name}`);
}

function sendRpc(msg) {
  process.stdout.write(`${JSON.stringify(msg)}\n`);
}

const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
rl.on('line', async (line) => {
  const trimmed = line.trim();
  if (!trimmed) return;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    return;
  }
  const { id, method, params } = req;
  if (method === 'initialize') {
    sendRpc({
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: 'sentinelforge-hydration-mcp', version: '3.0.0' },
      },
    });
    return;
  }
  if (method === 'notifications/initialized') return;
  if (method === 'tools/list') {
    sendRpc({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
    return;
  }
  if (method === 'tools/call') {
    try {
      const data = await handleToolCall(params?.name, params?.arguments);
      sendRpc({
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(data, null, 2) }],
        },
      });
    } catch (err) {
      sendRpc({
        jsonrpc: '2.0',
        id,
        result: {
          isError: true,
          content: [{ type: 'text', text: err instanceof Error ? err.message : String(err) }],
        },
      });
    }
    return;
  }
  if (id !== undefined) {
    sendRpc({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  }
});
