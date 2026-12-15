import { describe, expect, it } from 'vitest';
import {
  analyzeBinaryIntelligence,
  analyzeZeroDayHeuristics,
  runPipeline,
  scanStaticWithProcess,
  verifySymbolicConstraints,
} from '../src/index.js';

describe('zeroDayHeuristic & worker process transparency', () => {
  it('detects all 8 deterministic zero-day heuristic classes across vulnerable firmware inputs', () => {
    const vulnerableFixture = [
      'void handle_cmd(char *user_cmd) { system(user_cmd); }',
      'int check_write(const char *p) { if (access(p, 2) == 0) { return open(p, 2); } return -1; }',
      'obj = pickle.loads(raw_packet)',
      'cfg = yaml.load(untrusted_yaml)',
      '<!ENTITY secret SYSTEM "file:///etc/passwd">',
      'void copy_frame(char *src) { char buf[64]; strcpy(buf, src); }',
      'void dyn_stack(size_t n) { void *p = alloca(n); }',
      'void *alloc_items(size_t count) { return malloc(count * 32); }',
      'void copy_len(char *dst, char *src, int hdr_len) {',
      '  int n = hdr_len;',
      '  memcpy(dst, src, n);',
      '}',
      'void extract_tar_entry(char *dst) { fopen("../etc/init.d/rcS", "w"); }',
      'telnetd -l /bin/sh',
      'PermitRootLogin yes',
      'srand(time(0));',
      'const sessionToken = Math.random().toString(36);',
      'uint8_t aes_iv[16] = { 0x00, 0x00, 0x00, 0x00 };',
    ].join('\n');

    const report = analyzeZeroDayHeuristics({ text: vulnerableFixture });
    expect(report.riskScore).toBeGreaterThanOrEqual(80);
    expect(report.process.stage).toBe('zero-day-heuristic');
    expect(report.process.checksExecuted).toBe(8);
    expect(report.process.decisionRule.length).toBeGreaterThan(20);

    const cwes = new Set(report.factors.map((f) => f.cwe));
    expect(cwes.has('CWE-78')).toBe(true);
    expect(cwes.has('CWE-367')).toBe(true);
    expect(cwes.has('CWE-502')).toBe(true);
    expect(cwes.has('CWE-611')).toBe(true);
    expect(cwes.has('CWE-120')).toBe(true);
    expect(cwes.has('CWE-770')).toBe(true);
    expect(cwes.has('CWE-190')).toBe(true);
    expect(cwes.has('CWE-195')).toBe(true);
    expect(cwes.has('CWE-22')).toBe(true);
    expect(cwes.has('CWE-1258')).toBe(true);
    expect(cwes.has('CWE-338')).toBe(true);
    expect(cwes.has('CWE-330')).toBe(true);

    for (const f of report.factors) {
      expect(f.exploitationConcept.length).toBeGreaterThan(20);
      expect(f.remediation.length).toBeGreaterThan(20);
      expect(f.lineNumber).toBeTypeOf('number');
    }
  });

  it('avoids false positives on safely guarded firmware patterns', () => {
    const cleanFixture = [
      'system("sync");',
      'cfg = yaml.safe_load(trusted_yaml)',
      'void *safe_alloc() { return alloca(64); }',
      'int safe_copy(char *dst, char *src, int len) {',
      '  if (len < 0 || len > sizeof(dst)) return -1;',
      '  memcpy(dst, src, len);',
      '  return 0;',
      '}',
      'void safe_open(const char *rel) {',
      '  char resolved[256];',
      '  realpath(rel, resolved);',
      '  fopen("../safe/path", "r");',
      '}',
      'const token = crypto.randomBytes(32).toString("hex");',
    ].join('\n');

    const report = analyzeZeroDayHeuristics({ text: cleanFixture });
    expect(report.factors).toHaveLength(0);
    expect(report.riskScore).toBe(0);
  });

  it('extracts heuristic signals from raw binary Uint8Array payloads', () => {
    const binary = new TextEncoder().encode('\x7fELF\x00\x00telnetd -l /bin/sh\x00init=/bin/sh\x00strcpy(dst, src)\x00');
    const report = analyzeZeroDayHeuristics({ text: '', binary });
    expect(report.factors.length).toBeGreaterThanOrEqual(2);
    expect(report.process.inputsAnalyzed.some((s) => s.startsWith('binary('))).toBe(true);
  });

  it('attaches ProcessMetadata to static, binaryIntel, symbolic, and full pipeline artifacts', async () => {
    const sampleText = 'OpenWrt\nGCC: (GNU) 12.2.0\nstrcpy(dst, src);\nMD5_Init(ctx);\nsystem(cmd);\n';
    const staticRes = scanStaticWithProcess(sampleText);
    expect(staticRes.process.stage).toBe('static');
    expect(staticRes.sinks.length).toBeGreaterThan(0);

    const intel = analyzeBinaryIntelligence({ text: sampleText, sinks: staticRes.sinks });
    expect(intel.process?.stage).toBe('binary-intel');

    const symbolic = verifySymbolicConstraints(sampleText);
    expect(symbolic.process?.stage).toBe('symbolic');

    const elf = new Uint8Array(64);
    elf[0] = 0x7f;
    elf[1] = 0x45;
    elf[2] = 0x4c;
    elf[3] = 0x46;
    const state = await runPipeline(elf, { version: '2.1.0-test' }, { textForStatic: sampleText });
    expect(state.artifacts.zeroDayHeuristics).toBeDefined();
    expect(state.artifacts.zeroDayHeuristics!.factors.length).toBeGreaterThan(0);
    expect(state.artifacts.processTrace).toBeDefined();
    const stages = state.artifacts.processTrace!.map((p) => p.stage);
    expect(stages).toEqual(
      expect.arrayContaining(['acquisition', 'unpack', 'static', 'sbom', 'binary-intel', 'symbolic', 'zero-day-heuristic']),
    );
  });
});
