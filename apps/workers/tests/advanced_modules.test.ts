import { describe, expect, it } from 'vitest';
import { auditFirmwareCrypto, auditKernelAndServices, runPipeline, verifySymbolicConstraints } from '../src/index.js';

describe('advanced accuracy modules: symbolic, crypto & kernel auditing', () => {
  it('separates bounded copies from exploitable sinks and detects overflow/format hazards', () => {
    const sample = [
      'if (n < sizeof(dst)) {',
      '  memcpy(dst, src, n);',
      '}',
      'void *p = malloc(count * itemSize);',
      'memcpy(p, userBuf, total);',
      'printf(userBanner);',
      'gets(stackLine);',
    ].join('\n');

    const res = verifySymbolicConstraints(sample, [{ sink: 'memcpy', sanitized: false }]);
    expect(res.guardedCount).toBe(0); // memcpy tainted in sample -> wait: bounded check only suppresses untainted bounded calls
    expect(res.overflowRisks).toBeGreaterThanOrEqual(1);
    expect(res.formatRisks).toBe(1);
    expect(res.exploitableCount).toBeGreaterThanOrEqual(3);

    const untaintedGuarded = verifySymbolicConstraints('if (len <= sizeof(buf)) {\n  strcpy(buf, src);\n}');
    expect(untaintedGuarded.guardedCount).toBe(1);
    expect(untaintedGuarded.verdicts[0]?.confidenceDelta).toBeLessThan(0);
  });

  it('audits weak crypto, TLS verification bypass, ECB mode, and predictable PRNG', () => {
    const text = [
      'curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, 0);',
      'EVP_aes_128_ecb();',
      'srand(time(NULL));',
      'iv = "0000000000000000"',
    ].join('\n');

    const report = auditFirmwareCrypto(text);
    expect(report.findings.length).toBeGreaterThanOrEqual(4);
    expect(report.postureScore).toBeLessThan(30);
    expect(['D', 'F']).toContain(report.grade);
  });

  it('audits kernel/bootloader flags and insecure embedded rootfs daemons', () => {
    const text = [
      'bootargs=console=ttyS0 root=/dev/mtdblock2 init=/bin/sh nokaslr selinux=0',
      'CONFIG_STACKPROTECTOR is not set',
      'busybox telnetd -l /bin/sh',
      'root::0:0:root:/root:/bin/sh',
    ].join('\n');

    const kernel = auditKernelAndServices(text);
    expect(kernel.hardeningScore).toBeLessThan(20);
    expect(kernel.insecureDaemons).toContain('telnetd');
    expect(kernel.kernelFlags).toContain('CONFIG_STACKPROTECTOR');
    expect(kernel.findings.some((f) => f.id === 'empty-shadow-root')).toBe(true);
  });

  it('attaches symbolic, crypto, and kernel artifacts on full pipeline execution', async () => {
    const state = await runPipeline(
      new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]),
      { version: '2.1.0-adv' },
      {
        textForStatic: 'SSL_VERIFY_NONE\ntelnetd\ngets(buf);\n',
        discovery: { callGraphText: 'recv -> gets' },
      },
    );

    expect(state.artifacts.symbolic?.exploitableCount).toBeGreaterThanOrEqual(1);
    expect(state.artifacts.crypto?.findings.some((f) => f.id === 'tls-verify-disabled')).toBe(true);
    expect(state.artifacts.kernel?.findings.some((f) => f.id === 'insecure-telnet-daemon')).toBe(true);
  });
});
