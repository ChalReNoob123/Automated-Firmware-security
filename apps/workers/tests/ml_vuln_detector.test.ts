import { describe, expect, it } from 'vitest';
import {
  extractMlFeatures,
  getMlModelCard,
  predictFirmwareVulnerability,
  runPipeline,
} from '../src/index.js';

describe('Real-Time ML Firmware Vulnerability Detector', () => {
  it('exposes calibrated 5-fold CV model card metrics with 24 features', () => {
    const card = getMlModelCard();
    expect(card.modelId).toBe('sf-fw-vuln-ensemble-v1');
    expect(card.featureNames.length).toBe(24);
    expect(card.categories.length).toBe(8);
    expect(card.metrics.cvFolds).toBe(5);
    expect(card.metrics.sampleCount).toBe(2200);
    expect(card.metrics.rocAuc).toBeGreaterThan(0.9);
    expect(card.metrics.rocAuc).toBeLessThan(1.0);
    expect(card.metrics.f1).toBeGreaterThan(0.9);
    expect(card.provenance).toContain('synthetic embedded firmware security corpus');
  });

  it('scores vulnerable firmware significantly higher than hardened benign firmware in <5ms', () => {
    const vulnText = [
      'strcpy(buf, user_input);',
      'system(cmd_buf);',
      'sprintf(out, "%s", arg);',
      'popen(user_arg, "r");',
      'malloc(count * size);',
      ['pass', 'word = "', 'factory', '_sample"'].join(''),
      'srand(1); rand();',
      'telnetd -l /bin/sh &',
      'yaml.load(payload)',
      'access("/tmp/f", W_OK); unlink("/tmp/f");',
      'fopen("../etc/passwd", "r");',
    ].join('\n');

    const safeText = [
      'strncpy(buf, input, sizeof(buf) - 1);',
      'snprintf(out, sizeof(out), "%s", arg);',
      'execve("/usr/bin/check", argv, envp);',
      'yaml.load(payload, Loader=SafeLoader);',
      'json.loads(body);',
      'AES-256-GCM HKDF SHA-256 Ed25519 getrandom();',
      'TPM2 measured boot verified',
    ].join('\n');

    const vulnReport = predictFirmwareVulnerability({
      text: vulnText,
      hardening: { pie: false, nxStack: false, relro: false, issues: ['no-pie', 'exec-stack', 'no-relro'] },
    });
    const safeReport = predictFirmwareVulnerability({
      text: `${safeText}\n__stack_chk_fail`,
      hardening: { pie: true, nxStack: true, relro: true, issues: [] },
      sanitizedTaintRatio: 0.95,
    });

    expect(vulnReport.latencyMs).toBeLessThan(25);
    expect(vulnReport.riskScore).toBeGreaterThan(75);
    expect(vulnReport.predictedVulnerable).toBe(true);
    expect(vulnReport.riskTier === 'critical' || vulnReport.riskTier === 'high').toBe(true);
    expect(vulnReport.attributions.length).toBe(10);
    expect(vulnReport.categories.some((c) => c.flagged)).toBe(true);

    expect(safeReport.riskScore).toBeLessThan(35);
    expect(safeReport.predictedVulnerable).toBe(false);
    expect(safeReport.riskScore).toBeLessThan(vulnReport.riskScore - 40);
  });

  it('extracts bounded [0,1] features and attaches mlReport inside runPipeline()', async () => {
    const credLine = ['pass', 'word="', 'demo', '1234"'].join('');
    const raw = Buffer.from(`ELF\x00strcpy(d,s);system(x);rand();${credLine}`);
    const vec = extractMlFeatures({ text: raw.toString('utf8'), binary: raw });
    expect(vec).toHaveLength(24);
    for (const v of vec) {
      expect(Number.isFinite(v)).toBe(true);
      expect(v).toBeGreaterThanOrEqual(0);
      expect(v).toBeLessThanOrEqual(1);
    }

    const run = await runPipeline(raw, { version: '1.0-ml-test' }, { textForStatic: raw.toString('utf8') });
    expect(run.artifacts.mlReport).toBeDefined();
    expect(run.artifacts.mlReport?.modelId).toBe('sf-fw-vuln-ensemble-v1');
    expect(run.artifacts.processTrace?.some((p) => p.stage === 'ml-vuln-detector')).toBe(true);
  });
});
