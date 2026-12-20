// Round 38 capability tests: broader ELF architectures, embedded filesystems,
// QEMU arch routing, and evidence-graded zero-day assessment (incl. false
// positive suppression).
import { describe, expect, it } from 'vitest';
import {
  assessZeroDayEvidence,
  analyzeZeroDayHeuristics,
  buildTwin,
  detectContainers,
  parseElf,
  planUnpack,
  probeFilesystem,
  QEMU_ARCHS,
  qemuBinaryFor,
  type TaintPath,
} from '../src/index.js';

function elf(opts: { bits: 32 | 64; endian: 'little' | 'big'; machine: number; size?: number }): Uint8Array {
  const size = opts.size ?? (opts.bits === 64 ? 64 : 52);
  const buf = Buffer.alloc(size);
  buf.set([0x7f, 0x45, 0x4c, 0x46], 0);
  buf[4] = opts.bits === 64 ? 2 : 1;
  const le = opts.endian === 'little';
  buf[5] = le ? 1 : 2;
  buf[6] = 1;
  if (le) {
    buf.writeUInt16LE(opts.machine, 18);
    buf.writeUInt16LE(2, 16);
  } else {
    buf.writeUInt16BE(opts.machine, 18);
    buf.writeUInt16BE(2, 16);
  }
  return new Uint8Array(buf);
}

describe('ELF architecture expansion', () => {
  it('decodes MIPS, PowerPC, RISC-V, AArch64 and Xtensa ISA variants', () => {
    const mips64 = parseElf(elf({ bits: 64, endian: 'big', machine: 8 }));
    expect(mips64).toMatchObject({ valid: true, machine: 'MIPS', isa: 'MIPS64', bits: 64, endian: 'big', bigEndian: true });

    const mipsel = parseElf(elf({ bits: 32, endian: 'little', machine: 8 }));
    expect(mipsel).toMatchObject({ valid: true, machine: 'MIPS', isa: 'MIPS32', bits: 32, endian: 'little', bigEndian: false });

    const ppc = parseElf(elf({ bits: 32, endian: 'big', machine: 20 }));
    expect(ppc).toMatchObject({ valid: true, machine: 'PowerPC', isa: 'PowerPC32', endian: 'big' });

    const ppc64 = parseElf(elf({ bits: 64, endian: 'little', machine: 21 }));
    expect(ppc64).toMatchObject({ valid: true, machine: 'PowerPC64', isa: 'PowerPC64', endian: 'little' });

    const rv32 = parseElf(elf({ bits: 32, endian: 'little', machine: 243 }));
    expect(rv32).toMatchObject({ valid: true, machine: 'RISC-V', isa: 'RISC-V 32' });

    const rv64 = parseElf(elf({ bits: 64, endian: 'little', machine: 243 }));
    expect(rv64).toMatchObject({ valid: true, machine: 'RISC-V', isa: 'RISC-V 64' });

    const arm64 = parseElf(elf({ bits: 64, endian: 'little', machine: 183 }));
    expect(arm64).toMatchObject({ valid: true, machine: 'AArch64', isa: 'AArch64' });

    const xtensa = parseElf(elf({ bits: 32, endian: 'little', machine: 94 }));
    expect(xtensa).toMatchObject({ valid: true, machine: 'Xtensa', isa: 'Xtensa (ESP32-class)' });

    // New embedded machine codes are named, not "unknown".
    for (const [code, name] of [
      [83, 'AVR'],
      [92, 'OpenRISC'],
      [93, 'ARC'],
      [105, 'MSP430'],
      [189, 'Xilinx MicroBlaze'],
      [258, 'LoongArch'],
      [42, 'SuperH'],
    ] as const) {
      expect(parseElf(elf({ bits: 32, endian: 'little', machine: code }))).toMatchObject({ valid: true, machine: name });
    }
  });

  it('routes ELF class/endianness to the right QEMU system arch', () => {
    const img = (machine: number, bits: 32 | 64, endian: 'little' | 'big') => ({
      firmwareId: 'fw-1',
      version: '1.0',
      sha256: 'a'.repeat(64),
      bytes: 64,
      data: elf({ bits, endian, machine }),
    });
    expect(buildTwin({ memoryMb: 256, image: img(8, 32, 'little') }).arch).toBe('mipsel');
    expect(buildTwin({ memoryMb: 256, image: img(8, 64, 'big') }).arch).toBe('mips64');
    expect(buildTwin({ memoryMb: 256, image: img(20, 32, 'big') }).arch).toBe('ppc');
    expect(buildTwin({ memoryMb: 256, image: img(21, 64, 'little') }).arch).toBe('ppc64le');
    expect(buildTwin({ memoryMb: 256, image: img(243, 32, 'little') }).arch).toBe('riscv32');
    expect(buildTwin({ memoryMb: 256, image: img(243, 64, 'little') }).arch).toBe('riscv64');

    for (const arch of ['mips', 'mipsel', 'mips64', 'mips64el', 'ppc', 'ppc64', 'ppc64le', 'riscv32', 'riscv64']) {
      expect(QEMU_ARCHS).toContain(arch);
    }
    const prev = process.env.EMULATOR_QEMU_BIN;
    try {
      process.env.EMULATOR_QEMU_BIN = 'qemu-system-riscv64-custom';
      expect(qemuBinaryFor('riscv64')).toBe('qemu-system-riscv64-custom');
      process.env.EMULATOR_QEMU_BIN = 'Z:\\does\\not\\exist\\qemu.exe';
      expect(qemuBinaryFor('riscv64')).toBeNull();
    } finally {
      if (prev === undefined) delete process.env.EMULATOR_QEMU_BIN;
      else process.env.EMULATOR_QEMU_BIN = prev;
    }
  });
});

describe('embedded container and filesystem expansion', () => {
  const at = (size: number, offset: number, bytes: number[]) => {
    const buf = new Uint8Array(size);
    buf.set(bytes, offset);
    return buf;
  };

  it('detects additional embedded compression and archive containers', () => {
    const cases: [string, Uint8Array][] = [
      ['bzip2', at(32, 0, [0x42, 0x5a, 0x68, 0x39])],
      ['lz4', at(32, 0, [0x04, 0x22, 0x4d, 0x18])],
      ['zstd', at(32, 0, [0x28, 0xb5, 0x2f, 0xfd])],
      ['lzop', at(32, 0, [0x89, 0x4c, 0x5a, 0x4f])],
      ['xz', at(32, 0, [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00])],
      ['fit-dtb', at(64, 0, [0xd0, 0x0d, 0xfe, 0xed])],
      ['cpio', at(64, 0, [0x30, 0x37, 0x30, 0x37, 0x30, 0x31])],
    ];
    for (const [kind, buf] of cases) {
      expect(detectContainers(buf).map((h) => h.kind), kind).toContain(kind);
    }
  });

  it('probes superblocks for ext, cramfs, romfs, tar and fit-dtb without native tools', () => {
    // ext superblock starts at 0x400; s_magic (0xef53) sits at superblock+0x38 (0x438).
    const ext = new Uint8Array(0x500);
    ext.set([0x53, 0xef], 0x438);
    const ev = new DataView(ext.buffer);
    ev.setUint32(0x400 + 0x4, 2, true); // blocks count low
    ev.setUint32(0x400 + 0x18, 0, true); // log block size = 1024 << 0
    ev.setUint32(0x400 + 0x0, 42, true); // inodes count
    const extPlan = planUnpack(ext);
    const extProbe = extPlan.filesystems.find((f) => f.kind === 'ext');
    expect(extProbe).toMatchObject({ label: 'ext2/3/4', files: 42, compression: 'none' });
    expect(extProbe?.bytes).toBe(2 * 1024);

    const cram = at(96, 0, [0x45, 0x3d, 0xcd, 0x28]);
    const cv = new DataView(cram.buffer);
    cv.setUint32(4, 8192, true);
    cv.setUint32(40, 3, true);
    cv.setUint32(44, 7, true);
    cram.set(Buffer.from('rootfs'), 48);
    expect(probeFilesystem(cram, { kind: 'cramfs', offset: 0 })).toMatchObject({ label: 'CramFS', files: 7, compression: 'zlib' });

    const rom = at(64, 0, [0x2d, 0x72, 0x6f, 0x6d, 0x31, 0x66, 0x73, 0x2d]);
    new DataView(rom.buffer).setUint32(8, 4096, false);
    rom.set(Buffer.from('initramfs'), 16);
    expect(probeFilesystem(rom, { kind: 'romfs', offset: 0 })).toMatchObject({ label: 'ROMFS', bytes: 4096, compression: 'none' });

    const tar = new Uint8Array(600);
    tar.set(Buffer.from('etc/config'), 0);
    tar.set(Buffer.from('ustar'), 257);
    expect(detectContainers(tar).map((h) => h.kind)).toContain('tar');
    expect(probeFilesystem(tar, { kind: 'tar', offset: 0 })).toMatchObject({ label: 'POSIX tar', version: 'ustar' });

    const fdt = at(64, 0, [0xd0, 0x0d, 0xfe, 0xed]);
    new DataView(fdt.buffer).setUint32(4, 4096, false);
    expect(probeFilesystem(fdt, { kind: 'fit-dtb', offset: 0 })).toMatchObject({ label: 'Flattened Device Tree / FIT', bytes: 4096 });
  });
});

describe('evidence-graded zero-day assessment', () => {
  it('suppresses a heuristic hit when symbolic analysis proves the same sink guarded', () => {
    const text = 'system(cmd_from_config);\n';
    const heuristics = analyzeZeroDayHeuristics({ text });
    const cmd = heuristics.factors.find((f) => f.cwe === 'CWE-78');
    expect(cmd).toBeTruthy();

    const report = assessZeroDayEvidence({
      heuristics,
      symbolic: {
        verdicts: [
          {
            sink: 'system',
            status: 'guarded',
            lineNumber: cmd!.lineNumber ?? 1,
            constraintSummary: 'fixed argv array with no shell interpolation',
            integerOverflowRisk: false,
            formatStringRisk: false,
            confidenceDelta: -0.35,
          },
        ],
        exploitableCount: 0,
        guardedCount: 1,
        overflowRisks: 0,
        formatRisks: 0,
        accuracyBoost: 10,
      },
      taintPaths: [],
      fuzzCrashes: [],
      protocolFindings: 0,
    });

    expect(report.suppressed.length).toBeGreaterThanOrEqual(1);
    expect(report.suppressed[0].cwe).toBe('CWE-78');
    expect(report.suppressed[0].reason).toMatch(/symbolic constraint verified bounds guard/);
    expect(report.candidates.some((c) => c.cwe === 'CWE-78')).toBe(false);
    expect(report.process?.stage).toBe('zero-day-assessment');
  });

  it('confirms memory corruption only with independent symbolic/taint corroboration and never invents CVEs', () => {
    const text = 'strcpy(dst, src);\n';
    const heuristics = analyzeZeroDayHeuristics({ text });
    const report = assessZeroDayEvidence({
      heuristics,
      symbolic: {
        verdicts: [
          {
            sink: 'strcpy',
            status: 'exploitable',
            lineNumber: 1,
            constraintSummary: 'no upper bound on source length',
            integerOverflowRisk: false,
            formatStringRisk: false,
            confidenceDelta: 0.25,
          },
        ],
        exploitableCount: 1,
        guardedCount: 0,
        overflowRisks: 0,
        formatRisks: 0,
        accuracyBoost: 5,
      },
      taintPaths: [
        {
          source: 'recv',
          sink: 'strcpy',
          path: ['recv', 'parse_packet', 'strcpy'],
          sanitized: false,
        } satisfies TaintPath,
      ],
      fuzzCrashes: [],
      protocolFindings: 0,
    });

    const hit = report.candidates.find((c) => c.cwe === 'CWE-120');
    expect(hit).toBeTruthy();
    expect(hit!.grade).toBe('confirmed');
    expect(hit!.confidence).toBe('high');
    expect(hit!.corroboratedBy).toEqual(expect.arrayContaining(['symbolic', 'taint']));
    expect(hit!.evidenceSources).toContain('heuristic');
    expect(hit!.id).toMatch(/^SF-ZDC-[0-9a-f]{8}$/);
    expect(JSON.stringify(report)).not.toMatch(/CVE-\d{4}-\d{4,}/);
    expect(report.summary.confirmed).toBeGreaterThanOrEqual(1);
    expect(report.summary.evidenceQuality).toBe('high');
  });

  it('queues single-source heuristic hits as needs-review, not confirmed', () => {
    const heuristics = analyzeZeroDayHeuristics({ text: 'strcpy(dst, src);\n' });
    const report = assessZeroDayEvidence({ heuristics, symbolic: { verdicts: [], exploitableCount: 0, guardedCount: 0, overflowRisks: 0, formatRisks: 0, accuracyBoost: 0 } });
    const hit = report.candidates.find((c) => c.cwe === 'CWE-120');
    expect(hit).toBeTruthy();
    expect(hit!.grade).toBe('needs-review');
    expect(hit!.confidence).not.toBe('high');
    expect(hit!.corroboratedBy).toEqual([]);
  });
});
