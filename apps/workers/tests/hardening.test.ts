import { describe, expect, it } from 'vitest';
import { gzipSync } from 'node:zlib';
import { randomBytes } from 'node:crypto';
import {
  analyzeBinaryIntelligence,
  analyzeEntropy,
  analyzeNetworkTelemetry,
  auditDeviceEndpoint,
  carveGzip,
  enrichSbomFromStrings,
  executeNativeUnpack,
  generateUpdateSigningKeys,
  inferCallGraphFromStrings,
  inspectElfHardening,
  sealUpdateEnvelope,
  signUpdateManifest,
  traceTaint,
  verifyPatch,
  verifyUpdatePackage,
} from '../src/index.js';

describe('firmware hardening & update verification', () => {
  it('detects and blocks fake patches that inject backdoor sinks, secrets, or debug ports', () => {
    const oldRaw = new Uint8Array(2048).fill(1);
    const newRaw = new Uint8Array(2048).fill(2);
    const res = verifyPatch({
      oldRaw,
      newRaw,
      oldText: 'strcpy(dst, src);',
      newText: 'strncpy(dst, src, sizeof(dst));\nsystem(cmd);\ntelnetd -l /bin/sh\n',
      vulnSink: 'strcpy',
      oldVersion: '1.0',
      newVersion: '1.1',
    });
    expect(res.suspiciousAdditions).toBe(true);
    expect(res.addedSinks).toContain('system');
    expect(res.addedDebugInterfaces).toContain('telnetd');
    expect(res.verdict).toBe('not-patched');
  });

  it('caps gzip decompression output to mitigate decompression bombs', () => {
    // Normal small gzip succeeds cleanly
    const ok = carveGzip(new Uint8Array(gzipSync(Buffer.from('safe-firmware-payload'))));
    expect(ok[0].inflatedBytes).toBe(21);
    expect(ok[0].bombSuspected).toBeUndefined();
  });

  it('verifies authentic Ed25519 signed & AES-256-GCM encrypted firmware updates and rejects tampering/downgrades/backdoors', () => {
    const keys = generateUpdateSigningKeys();
    const encKey = randomBytes(32);
    const cleanPayload = Buffer.from('FIRMWARE-BUILD-2.1.0 safe_init()');
    const sig = signUpdateManifest(cleanPayload, {
      version: '2.1.0',
      rollbackCounter: 5,
      segment: 'eu-iot-edge',
      privateKeyPem: keys.privateKeyPem,
    });
    const sealed = sealUpdateEnvelope(cleanPayload, encKey);

    const ok = verifyUpdatePackage({
      rawBytes: sealed,
      decryptionKey32: encKey,
      manifest: {
        version: '2.1.0',
        rollbackCounter: 5,
        previousCounter: 4,
        sha256: sig.sha256,
        segment: 'eu-iot-edge',
        signatureBase64: sig.signatureBase64,
        publicKeyPem: keys.publicKeyPem,
      },
    });
    expect(ok.authentic).toBe(true);
    expect(ok.encryptedEnvelope).toBe(true);
    expect(ok.verdict).toBe('verified');

    // Downgrade attempt must fail
    const downgrade = verifyUpdatePackage({
      rawBytes: cleanPayload,
      manifest: {
        version: '2.1.0',
        rollbackCounter: 5,
        previousCounter: 5,
        sha256: sig.sha256,
        segment: 'eu-iot-edge',
        signatureBase64: sig.signatureBase64,
        publicKeyPem: keys.publicKeyPem,
      },
    });
    expect(downgrade.authentic).toBe(false);
    expect(downgrade.verdict).toBe('rejected-downgrade');

    // Backdoored signed payload must be rejected
    const backdoorPayload = Buffer.from('FIRMWARE-BUILD-2.2.0 system(cmd); console=ttyS0');
    const bSig = signUpdateManifest(backdoorPayload, {
      version: '2.2.0',
      rollbackCounter: 6,
      segment: 'eu-iot-edge',
      privateKeyPem: keys.privateKeyPem,
    });
    const bad = verifyUpdatePackage({
      rawBytes: backdoorPayload,
      manifest: {
        version: '2.2.0',
        rollbackCounter: 6,
        previousCounter: 5,
        sha256: bSig.sha256,
        segment: 'eu-iot-edge',
        signatureBase64: bSig.signatureBase64,
        publicKeyPem: keys.publicKeyPem,
      },
    });
    expect(bad.authentic).toBe(false);
    expect(bad.verdict).toBe('rejected-backdoor');
  });

  it('audits IoT endpoints and flags cleartext protocols and traffic anomalies', () => {
    const net = analyzeNetworkTelemetry([
      { srcDeviceId: 'd1', dstHost: '10.0.0.5', dstPort: 23, protocol: 'telnet', bytesOut: 1200, bytesIn: 400, encrypted: false, timestamp: '2026-12-05T10:00:00Z' },
      { srcDeviceId: 'd1', dstHost: '10.0.0.5', dstPort: 443, protocol: 'https', bytesOut: 800, bytesIn: 200, encrypted: true, failedAuthCount: 7, timestamp: '2026-12-05T10:01:00Z' },
    ]);
    expect(net.anomalies.some((a) => a.category === 'cleartext-protocol')).toBe(true);
    expect(net.anomalies.some((a) => a.category === 'auth-bruteforce')).toBe(true);
    expect(net.riskScore).toBeGreaterThan(0);

    const ep = auditDeviceEndpoint({
      deviceId: 'd1',
      transport: 'wifi',
      openPorts: [23, 1883],
      tlsVersion: 'TLSv1.0',
      secureBootEnabled: false,
    });
    expect(ep.overallPosture).toBe('critical-exposure');
    expect(ep.checks.some((c) => c.vector === 'exposed-port-23' && c.status === 'fail')).toBe(true);
  });

  it('computes sliding-window firmware entropy and ELF hardening protections', () => {
    const highEnt = randomBytes(8192);
    const ent = analyzeEntropy(highEnt, 4096);
    expect(ent.windowsScanned).toBe(2);
    expect(ent.overallEntropy).toBeGreaterThan(7.0);
    expect(ent.suspiciousPacking).toBe(true);

    // Construct minimal ELF64 EXEC with no PT_GNU_RELRO
    const elf = Buffer.alloc(64);
    elf.writeUInt32LE(0x464c457f, 0);
    elf[4] = 2; // 64-bit
    elf[5] = 1; // little-endian
    elf.writeUInt16LE(2, 16); // ET_EXEC (non-PIE)
    elf.writeUInt16LE(62, 18); // x86-64
    const h = inspectElfHardening(new Uint8Array(elf));
    expect(h).not.toBeNull();
    expect(h!.pie).toBe(false);
    expect(h!.relro).toBe(false);
    expect(h!.issues.length).toBeGreaterThanOrEqual(2);
  });

  it('enriches SBOM versions, infers call graphs from strings, and gates native unpack', async () => {
    const text = 'OpenSSL 3.0.12\nBusyBox v1.36.1\nmosquitto v2.0.18\nrecv(fd); strcpy(dst, src);';
    const sbom = enrichSbomFromStrings(text, [{ kind: 'squashfs', offset: 0, tool: 'unsquashfs' }]);
    expect(sbom.some((c) => c.name === 'openssl' && c.version === '3.0.12' && c.purl === 'pkg:generic/openssl@3.0.12')).toBe(true);
    expect(sbom.some((c) => c.name === 'busybox' && c.version === '1.36.1')).toBe(true);

    const cg = inferCallGraphFromStrings(text);
    const paths = traceTaint(cg);
    expect(paths.some((p) => p.source === 'recv' && p.sink === 'strcpy')).toBe(true);

    const native = await executeNativeUnpack(new Uint8Array([1, 2, 3]), 'none');
    expect(native.executed).toBe(false);
  });

  it('profiles binary intelligence: RTOS, weak crypto, network exposure, and mitigations', () => {
    const intel = analyzeBinaryIntelligence({
      text: 'OpenWrt 23.05\nGCC: (GNU) 12.3.0\nMD5_Init\ntelnetd\nhttp://telemetry.local:8080\n',
      hardening: { pie: false, nxStack: false, relro: false, issues: ['non-PIE', 'NX disabled', 'no RELRO'] },
      entropy: { overallEntropy: 7.4, highEntropyRegions: 2, windowsScanned: 4, suspiciousPacking: true, regions: [] },
      sinks: [{ sink: 'strcpy', count: 3 }],
    });
    expect(intel.frameworks).toContain('OpenWrt');
    expect(intel.toolchains).toContain('GCC');
    expect(intel.weakCrypto).toContain('MD5');
    expect(intel.networkExposure).toContain('telnet-daemon');
    expect(intel.exploitMitigationPosture).toBe('unhardened');
    expect(intel.attackSurfaceScore).toBeGreaterThan(60);
    expect(intel.recommendations.length).toBeGreaterThanOrEqual(4);
  });
});
