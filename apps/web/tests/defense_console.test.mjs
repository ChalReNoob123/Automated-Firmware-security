import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const webRoot = path.resolve(__dirname, '..');
const repoRoot = path.resolve(webRoot, '..', '..');

test('Solidity smart contracts and Defense Grid console pages exist and wire all D1–D5 API endpoints', () => {
  for (const rel of [
    'contracts/SentinelAccessControl.sol',
    'contracts/SentinelAuditLedger.sol',
    'contracts/README.md',
  ]) {
    const p = path.join(repoRoot, rel);
    assert.ok(fs.existsSync(p), `Missing contract file: ${rel}`);
  }

  const solAccess = fs.readFileSync(path.join(repoRoot, 'contracts/SentinelAccessControl.sol'), 'utf8');
  assert.match(solAccess, /pragma solidity \^0\.8\.24/);
  assert.match(solAccess, /function checkAccess\(/);
  assert.match(solAccess, /isolateOperator/);

  const pageSrc = fs.readFileSync(path.join(webRoot, 'app/defense/page.tsx'), 'utf8');
  assert.match(pageSrc, /DefenseConsole/);

  const uiSrc = fs.readFileSync(path.join(webRoot, 'app/defense/DefenseConsole.tsx'), 'utf8');
  for (const needle of [
    '/v1/defense/summary',
    '/v1/defense/blockchain',
    '/v1/defense/incidents/simulate',
    '/v1/defense/nodes/restore',
    '/v1/defense/endpoints',
    '/v1/defense/anti-re/protect',
    '/v1/defense/anti-re/rotate',
    '/v1/defense/challenge',
    '/v1/defense/challenge/verify',
    'MultiPageWorkspace',
    'BlenderUiElement',
  ]) {
    assert.ok(uiSrc.includes(needle), `DefenseConsole missing ${needle}`);
  }
});
