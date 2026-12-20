// Real binary analysis primitives (no native toolchain required).
// - parseElf: full ELF header decode (class/endianness/machine/entry/program+section counts)
// - carveGzip: member scan with header decode + best-effort inflate via node:zlib
// - detectNativeTools: probe for binwalk/unblob/qemu/yara/ghidra on PATH so the
//   containerized workers escalate to the real tool when present, with this module
//   as the always-available fallback. Surfaced via GET /v1/capabilities.
import { execFileSync } from 'node:child_process';
import { gunzipSync } from 'node:zlib';
import { qemuAvailable } from './qemu.js';

export type ElfInfo = {
  valid: true;
  bits: 32 | 64;
  endian: 'little' | 'big';
  machine: string;
  /** Concrete ISA variant derived from class/endianness (e.g. MIPS32, MIPS64, PowerPC64, RISC-V 64). */
  isa: string;
  machineCode: number;
  entry: string; // hex
  phCount: number;
  shCount: number;
  exeType: string;
  /** True for big-endian PowerPC/MIPS/ARM variants (useful for QEMU/endianness routing). */
  bigEndian: boolean;
};

// Broad embedded/SoC coverage: ARM/AArch64, MIPS, PowerPC, RISC-V, Xtensa (ESP32),
// ARC, AVR, MSP430, OpenRISC, SuperH, MicroBlaze, LoongArch, plus conventional hosts.
const MACHINES: Record<number, string> = {
  2: 'SPARC', 3: 'x86', 4: 'Motorola 68000', 8: 'MIPS', 15: 'PA-RISC', 18: 'SPARC32+',
  20: 'PowerPC', 21: 'PowerPC64', 22: 'S390', 40: 'ARM', 41: 'Alpha', 42: 'SuperH',
  43: 'SPARCv9', 50: 'IA-64', 62: 'x86-64', 76: 'C6000', 83: 'AVR', 88: 'M32R',
  92: 'OpenRISC', 93: 'ARC', 94: 'Xtensa', 105: 'MSP430', 106: 'Blackfin', 113: 'Altera Nios II',
  128: 'Renesas M32C', 140: 'TMS320C6000', 164: 'Qualcomm Hexagon', 167: 'LoongArch (old)',
  183: 'AArch64', 188: 'AMDGPU', 189: 'Xilinx MicroBlaze', 195: 'ARCv2', 243: 'RISC-V',
  247: 'Linux BPF', 252: 'C-SKY', 253: 'C-SKY', 258: 'LoongArch', 259: 'LoongArch',
};
const TYPES: Record<number, string> = { 0: 'NONE', 1: 'REL', 2: 'EXEC', 3: 'DYN', 4: 'CORE' };

// Round 33 — printable-string extraction. Until now the static stage only saw
// text a caller handed it (`textForStatic`), which is why an uploaded firmware
// image could never produce findings: the pipeline held the bytes but never
// looked inside them. This is the always-available substitute for binwalk's
// string carving — runs of printable ASCII (0x20–0x7e, no newlines) of at least
// `minLen`, joined with newlines and capped so a 16 MB blob of binary noise
// cannot blow up the scanner. It is a real read of the image, not a mock: the
// secrets/sink rules then run over what is actually in the file.
const MAX_STRING_SCAN_BYTES = 16 * 1024 * 1024;
const MAX_ENTROPY_SCAN_BYTES = 8 * 1024 * 1024;
const MAX_ENTROPY_WINDOW_BYTES = 1024 * 1024;

export function extractStrings(buf: Uint8Array, opts: { minLen?: number; maxBytes?: number } = {}): string {
  if (!(buf instanceof Uint8Array)) return '';
  const scanLen = Math.min(Math.max(0, Math.trunc(buf.byteLength)), MAX_STRING_SCAN_BYTES);
  const minLen = Math.min(Math.max(1, Math.trunc(opts.minLen ?? 4)), 4096);
  const maxBytes = Math.min(Math.max(1, Math.trunc(opts.maxBytes ?? 4 * 1024 * 1024)), MAX_STRING_SCAN_BYTES);
  const out: string[] = [];
  let start = -1;
  let total = 0;
  const flush = (end: number) => {
    if (start < 0) return;
    const len = end - start;
    if (len >= minLen && total < maxBytes) {
      const s = Buffer.from(buf.buffer, buf.byteOffset + start, len).toString('latin1');
      out.push(s);
      total += s.length + 1;
    }
    start = -1;
  };
  for (let i = 0; i < MAX_STRING_SCAN_BYTES && i < scanLen; i++) {
    const b = buf[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09) {
      if (start < 0) start = i;
    } else {
      flush(i);
    }
  }
  flush(scanLen);
  return out.join('\n');
}

export function parseElf(buf: Uint8Array): ElfInfo | { valid: false; reason: string } {
  if (buf.length < 52) return { valid: false, reason: 'too small for ELF header' };
  if (!(buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46)) return { valid: false, reason: 'bad magic' };
  const cls = buf[4];
  const enc = buf[5];
  if (cls !== 1 && cls !== 2) return { valid: false, reason: `unknown class ${cls}` };
  if (enc !== 1 && enc !== 2) return { valid: false, reason: `unknown endianness ${enc}` };
  const le = enc === 1;
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u16 = (o: number) => (le ? view.getUint16(o, true) : view.getUint16(o, false));
  const u32 = (o: number) => (le ? view.getUint32(o, true) : view.getUint32(o, false));
  const u64 = (o: number) => (le ? view.getBigUint64(o, true) : view.getBigUint64(o, false));
  const machineCode = u16(18);
  const is64 = cls === 2;
  const minLen = is64 ? 64 : 52;
  if (buf.length < minLen) return { valid: false, reason: 'truncated header' };
  const machine = MACHINES[machineCode] ?? `unknown(${machineCode})`;
  const endian: 'little' | 'big' = le ? 'little' : 'big';
  let isa = machine;
  if (machineCode === 8) isa = is64 ? 'MIPS64' : 'MIPS32';
  else if (machineCode === 20 || machineCode === 21) isa = is64 ? 'PowerPC64' : 'PowerPC32';
  else if (machineCode === 243) isa = is64 ? 'RISC-V 64' : 'RISC-V 32';
  else if (machineCode === 40) isa = is64 ? 'AArch64' : 'ARM32';
  else if (machineCode === 183) isa = 'AArch64';
  else if (machineCode === 3) isa = 'x86';
  else if (machineCode === 62) isa = 'x86-64';
  else if (machineCode === 94) isa = 'Xtensa (ESP32-class)';
  return {
    valid: true,
    bits: is64 ? 64 : 32,
    endian,
    machine,
    isa,
    machineCode,
    entry: '0x' + (is64 ? u64(24).toString(16) : u32(24).toString(16)),
    phCount: u16(is64 ? 56 : 44),
    shCount: u16(is64 ? 60 : 48),
    exeType: TYPES[u16(16)] ?? `unknown(${u16(16)})`,
    bigEndian: !le,
  };
}

export type GzipMember = {
  offset: number;
  mtime: number;
  os: string;
  name?: string;
  inflatedBytes: number | null; // null when trailing data defeats whole-buffer inflate or cap exceeded
  bombSuspected?: boolean;
};

const GZ_OS: Record<number, string> = { 0: 'FAT', 3: 'Unix', 7: 'Macintosh', 11: 'NTFS' };
const INFLATE_CAP = 32 * 1024 * 1024;
const MAX_INFLATE_OUTPUT = 32 * 1024 * 1024;
const MAX_CUMULATIVE_INFLATE = 64 * 1024 * 1024;

export function carveGzip(buf: Uint8Array): GzipMember[] {
  const out: GzipMember[] = [];
  let totalInflated = 0;
  for (let off = 0; off + 10 <= buf.length; off++) {
    if (!(buf[off] === 0x1f && buf[off + 1] === 0x8b && buf[off + 2] === 0x08)) continue;
    const flg = buf[off + 3];
    if (flg & 0xe0) continue; // reserved bits — not a real member
    let p = off + 10;
    if (flg & 0x04) {
      if (p + 2 > buf.length) continue;
      const xlen = buf[p] | (buf[p + 1] << 8);
      p += 2 + xlen;
    }
    if (flg & 0x08) {
      while (p < buf.length && buf[p] !== 0) p++;
      p++;
    }
    if (flg & 0x10) {
      while (p < buf.length && buf[p] !== 0) p++;
      p++;
    }
    if (flg & 0x02) p += 2;
    if (p > buf.length) continue;
    let name: string | undefined;
    if (flg & 0x08) {
      let np = off + 10 + (flg & 0x04 ? 2 + (buf[off + 10] | (buf[off + 11] << 8)) : 0);
      let s = '';
      while (np < buf.length && buf[np] !== 0 && s.length < 256) s += String.fromCharCode(buf[np++]);
      if (s) name = s;
    }
    let inflatedBytes: number | null = null;
    let bombSuspected = false;
    if (totalInflated < MAX_CUMULATIVE_INFLATE) {
      try {
        const remainingBudget = Math.max(1024, Math.min(MAX_INFLATE_OUTPUT, MAX_CUMULATIVE_INFLATE - totalInflated));
        const slice = Buffer.from(buf.subarray(off, Math.min(buf.length, off + INFLATE_CAP)));
        inflatedBytes = gunzipSync(slice, { maxOutputLength: remainingBudget }).length;
        totalInflated += inflatedBytes;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException | null)?.code;
        if (code === 'ERR_BUFFER_TOO_LARGE') bombSuspected = true;
        inflatedBytes = null;
      }
    } else {
      bombSuspected = true;
    }
    out.push({
      offset: off,
      mtime: buf[off + 4] | (buf[off + 5] << 8) | (buf[off + 6] << 16) | (buf[off + 7] << 24),
      os: GZ_OS[buf[off + 9]] ?? `unknown(${buf[off + 9]})`,
      ...(name ? { name } : {}),
      inflatedBytes,
      ...(bombSuspected ? { bombSuspected: true } : {}),
    });
    if (out.length >= 64) break; // sanity bound on pathological blobs
  }
  return out;
}

function onPath(bin: string): boolean {
  try {
    execFileSync(process.platform === 'win32' ? 'where' : 'which', [bin], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

export type NativeCaps = {
  binwalk: boolean;
  unblob: boolean;
  yara: boolean;
  ghidra: boolean;
  qemu: Record<string, boolean>;
};

// Probe the host for the heavy native toolchain. Container images install these;
// bare dev machines fall back to the pure-TS implementations above.
export function detectNativeTools(): NativeCaps {
  const qemu: Record<string, boolean> = {};
  for (const arch of ['arm', 'aarch64', 'mips', 'mipsel', 'x86', 'x86_64', 'riscv64'] as const) qemu[arch] = qemuAvailable(arch);
  return {
    binwalk: onPath('binwalk'),
    unblob: onPath('unblob'),
    yara: onPath('yara'),
    ghidra: onPath('ghidraRun') || onPath('analyzeHeadless'),
    qemu,
  };
}

export type EntropyWindow = {
  offset: number;
  bytes: number;
  entropy: number; // 0..8 bits/byte
  packedOrEncrypted: boolean;
};

export type EntropySummary = {
  overallEntropy: number;
  highEntropyRegions: number;
  windowsScanned: number;
  suspiciousPacking: boolean;
  regions: EntropyWindow[];
};

// Sliding-window Shannon entropy over firmware bytes (detects encrypted blobs,
// packed payloads, or obfuscated zero-day stages embedded inside images).
export function analyzeEntropy(buf: Uint8Array, windowBytes = 4096, maxRegions = 32): EntropySummary {
  if (!(buf instanceof Uint8Array) || buf.byteLength === 0) {
    return { overallEntropy: 0, highEntropyRegions: 0, windowsScanned: 0, suspiciousPacking: false, regions: [] };
  }
  const totalBytes = Math.min(Math.max(0, Math.trunc(buf.byteLength)), MAX_ENTROPY_SCAN_BYTES);
  const step = Math.min(Math.max(256, Math.trunc(windowBytes)), 65536);
  const regionCap = Math.min(Math.max(1, Math.trunc(maxRegions)), 256);

  // One reusable histogram per call instead of allocating 256*4 bytes per
  // window: a multi-thousand-window scan no longer churns megabytes of
  // short-lived typed arrays through the GC.
  const counts = new Uint32Array(256);
  const calc = (slice: Uint8Array) => {
    if (!(slice instanceof Uint8Array)) return 0;
    const len = Math.min(Math.max(0, Math.trunc(slice.byteLength)), MAX_ENTROPY_WINDOW_BYTES);
    if (len === 0) return 0;
    counts.fill(0);
    for (let i = 0; i < len; i++) counts[slice[i]]++;
    let h = 0;
    for (let b = 0; b < 256; b++) {
      const c = counts[b];
      if (!c) continue;
      const p = c / len;
      h -= p * Math.log2(p);
    }
    return +h.toFixed(3);
  };

  const overallEntropy = calc(buf.subarray(0, Math.min(totalBytes, MAX_ENTROPY_WINDOW_BYTES)));
  const regions: EntropyWindow[] = [];
  let highEntropyRegions = 0;
  let windowsScanned = 0;
  for (let off = 0; off < totalBytes && windowsScanned < 2048; off += step) {
    const slice = buf.subarray(off, Math.min(totalBytes, off + step));
    if (slice.byteLength < 64) continue;
    windowsScanned++;
    const e = calc(slice);
    const packedOrEncrypted = e >= 7.2;
    if (packedOrEncrypted) {
      highEntropyRegions++;
      if (regions.length < regionCap) regions.push({ offset: off, bytes: slice.byteLength, entropy: e, packedOrEncrypted });
    }
  }
  return {
    overallEntropy,
    highEntropyRegions,
    windowsScanned,
    suspiciousPacking: highEntropyRegions > 0 && overallEntropy >= 6.8,
    regions,
  };
}

export type ElfHardening = {
  pie: boolean;
  nxStack: boolean | null; // null when no PT_GNU_STACK header present
  relro: boolean;
  issues: string[];
};

// Inspect ELF program headers (when present in the buffer) for NX stack, PIE,
// and GNU_RELRO exploit-mitigation posture.
export function inspectElfHardening(buf: Uint8Array): ElfHardening | null {
  const info = parseElf(buf);
  if (!info.valid) return null;
  const le = info.endian === 'little';
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  const u32 = (o: number) => (le ? view.getUint32(o, true) : view.getUint32(o, false));
  const u16 = (o: number) => (le ? view.getUint16(o, true) : view.getUint16(o, false));
  const u64 = (o: number) => Number(le ? view.getBigUint64(o, true) : view.getBigUint64(o, false));

  const is64 = info.bits === 64;
  const phOff = is64 ? u64(32) : u32(28);
  const phEntSize = u16(is64 ? 54 : 42);
  const phNum = Math.min(info.phCount, 64);

  const PT_GNU_STACK = 0x6474e551;
  const PT_GNU_RELRO = 0x6474e552;
  const PF_X = 0x1;

  let nxStack: boolean | null = null;
  let relro = false;
  if (phOff > 0 && phEntSize >= (is64 ? 56 : 32)) {
    for (let i = 0; i < phNum; i++) {
      const off = phOff + i * phEntSize;
      if (off + phEntSize > buf.length) break;
      const pType = u32(off);
      const pFlags = is64 ? u32(off + 4) : u32(off + 24);
      if (pType === PT_GNU_STACK) nxStack = (pFlags & PF_X) === 0;
      if (pType === PT_GNU_RELRO) relro = true;
    }
  }

  const pie = info.exeType === 'DYN';
  const issues: string[] = [];
  if (!pie) issues.push('ELF is non-PIE (ASLR weakened)');
  if (nxStack === false) issues.push('PT_GNU_STACK is executable (NX disabled)');
  if (!relro) issues.push('No PT_GNU_RELRO segment (GOT overwrite exposure)');
  return { pie, nxStack, relro, issues };
}
