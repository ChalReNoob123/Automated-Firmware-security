import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const appDir = path.resolve(__dirname, '..', 'app');
const readApp = (rel) => fs.readFileSync(path.join(appDir, rel), 'utf8');

test('AttackRunner never fabricates a confirmed zero-day and keeps fixture wording', () => {
  const src = readApp('attacks/AttackRunner.tsx');
  assert.doesNotMatch(src, /confirmedZeroDay:\s*sc\.severity/);
  assert.match(src, /confirmedZeroDay:\s*false/);
  assert.doesNotMatch(src, /Confirmed "\$\{sc\.name\}"/);
  assert.match(src, /Reproduced "\$\{sc\.name\}"/);
  assert.ok(src.includes('sandboxed-fixture'), 'pinned fixture mode identifier must remain');
});

test('Reports labels CVE correlations by match kind, marks class estimates, and counts confirmed findings honestly', () => {
  const src = readApp('reports/Reports.tsx');
  assert.doesNotMatch(src, /CONFIRMED ZERO-DAYS/);
  assert.doesNotMatch(src, /NOVEL 0-DAY/);
  assert.doesNotMatch(src, /ZERO-DAY PRECEDENT/);
  assert.match(src, /confirmedFindings/);
  assert.match(src, /CONFIRMED FINDINGS/);
  assert.match(src, /CWE CLASS PRECEDENT/);
  assert.match(src, /N-DAY SBOM/);
  assert.match(src, /NOVEL CANDIDATE/);
  assert.match(src, /CWE Class Precedent \(Estimate\)/);
  assert.match(src, /Published CVE \(SBOM Match\)/);
  assert.match(src, /Not in NVD \(Novel Candidate\)/);
  assert.match(src, /cvssBasis === 'class-estimate'/);
  assert.match(src, /matched from SBOM components/);
  // Pre-existing web test pin: Reports must still contain the literal token.
  assert.match(src, /CONFIRMED CVEs/);
});

test('Manual command examples and Lab labels use honest CVE wording', () => {
  const manual = readApp('lib/manualCommands.ts');
  assert.ok(manual.includes('"confirmedZeroDay":false'));
  assert.ok(!manual.includes('"confirmedZeroDay":true'));

  const lab = readApp('lab/AndroidLab.tsx');
  assert.doesNotMatch(lab, /Confirmed CVE &amp; CWE Benchmarks/);
  assert.match(lab, /Correlated CVE &amp; CWE Benchmarks/);
  assert.match(lab, /Full CVE Correlation Report/);
});

test('FindingDetail annotates analysis findings as severity-class estimates', () => {
  const src = readApp('findings/[id]/FindingDetail.tsx');
  assert.match(src, /source\?: 'manual' \| 'analysis' \| null/);
  assert.match(src, /f\.source === 'analysis'/);
  assert.match(src, /severity-class estimate/);
  assert.match(src, /EPSS applies only to published CVEs/);
});

test('AppShell exposes the main workspace landmark and matching skip link', () => {
  const src = readApp('components/AppShell.tsx');
  assert.match(src, /<a href="#sf-main-content"/);
  assert.match(src, /<main id="sf-main-content"/);
  assert.doesNotMatch(src, /<div id="sf-main-content"/);
});

test('Reports page metadata reflects correlation rather than confirmation', () => {
  const src = readApp('reports/page.tsx');
  assert.match(src, /CVE correlations, zero-day class estimates/);
  assert.doesNotMatch(src, /sub="Confirmed CVEs/);
});
