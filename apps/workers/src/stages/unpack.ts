import { execFile } from 'node:child_process';
import { mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

// Stage 2 — Unpacking. Magic-byte container/filesystem detection (binwalk/unblob
// do the real extraction in the containerized worker; this module decides WHAT
// to run and WHERE). Scans embedded signatures in the first 64 KiB plus
// fixed-offset superblocks (ext at 0x438, tar ustar at 257, EROFS at 1024,
// ISO9660 at 0x8001). Pure TypeScript decoders surface read-only superblock
// metadata so analysts see filesystem facts even without native tools.

export type ContainerKind =
  | 'squashfs'
  | 'jffs2'
  | 'ubi'
  | 'ubifs'
  | 'trx'
  | 'uimage'
  | 'fit-dtb'
  | 'cramfs'
  | 'romfs'
  | 'erofs'
  | 'ext'
  | 'yaffs2'
  | 'iso9660'
  | 'cpio'
  | 'tar'
  | 'gzip'
  | 'bzip2'
  | 'lzma'
  | 'lz4'
  | 'zstd'
  | 'lzop'
  | 'xz'
  | 'zip'
  | 'elf';

export type ContainerHit = { kind: ContainerKind; offset: number; tool: string };

type MagicDef = {
  kind: ContainerKind;
  magic: number[];
  tool: string;
  /** Fixed offset when the signature only ever appears at a known superblock location. */
  at?: number;
  /** Additional offsets to try (e.g. little/big-endian superblocks). */
  altAt?: number[];
  /** Search the scan window for this signature (default true). */
  scan?: boolean;
};

const MAGICS: MagicDef[] = [
  { kind: 'squashfs', magic: [0x68, 0x73, 0x71, 0x73], tool: 'sasquatch/unsquashfs' }, // hsqs (LE)
  { kind: 'squashfs', magic: [0x73, 0x71, 0x73, 0x68], tool: 'sasquatch/unsquashfs' }, // sqsh (BE)
  { kind: 'jffs2', magic: [0x85, 0x19], tool: 'jefferson' },
  { kind: 'ubi', magic: [0x55, 0x42, 0x49, 0x23], tool: 'ubinize/ubireader' }, // UBI#
  { kind: 'ubifs', magic: [0x31, 0x18, 0x10, 0x06], tool: 'ubireader/ubifs' },
  { kind: 'ubifs', magic: [0x06, 0x10, 0x18, 0x31], tool: 'ubireader/ubifs' },
  { kind: 'trx', magic: [0x48, 0x44, 0x52, 0x30], tool: 'binwalk -e' }, // HDR0
  { kind: 'uimage', magic: [0x27, 0x05, 0x19, 0x56], tool: 'dumpimage (u-boot-tools)' },
  { kind: 'fit-dtb', magic: [0xd0, 0x0d, 0xfe, 0xed], tool: 'dtc/fdtget + binwalk' }, // FDT / FIT image
  { kind: 'cramfs', magic: [0x45, 0x3d, 0xcd, 0x28], tool: 'binwalk/cramfsck' },
  { kind: 'romfs', magic: [0x2d, 0x72, 0x6f, 0x6d, 0x31, 0x66, 0x73, 0x2d], tool: 'binwalk/genromfs' }, // -rom1fs-
  { kind: 'erofs', magic: [0xe2, 0xe1, 0xf5, 0xe0], tool: 'dump.erofs/fsck.erofs', at: 1024, scan: false },
  { kind: 'ext', magic: [0x53, 0xef], tool: 'debugfs/e2fsck', at: 0x438, scan: false }, // ext2/3/4 superblock
  { kind: 'yaffs2', magic: [0x59, 0x41, 0x46, 0x46], tool: 'unspare/unyaffs2' }, // YAFF
  { kind: 'iso9660', magic: [0x43, 0x44, 0x30, 0x30, 0x31], tool: '7z/isoextract', at: 0x8001, scan: false }, // CD001
  { kind: 'cpio', magic: [0x30, 0x37, 0x30, 0x37, 0x30, 0x31], tool: 'cpio -idmv (initramfs)' }, // 070701
  { kind: 'cpio', magic: [0x30, 0x37, 0x30, 0x37, 0x30, 0x32], tool: 'cpio -idmv (initramfs)' }, // 070702
  { kind: 'cpio', magic: [0x30, 0x37, 0x30, 0x37, 0x30, 0x37], tool: 'cpio -idmv', at: 0, scan: false }, // 070707
  { kind: 'tar', magic: [0x75, 0x73, 0x74, 0x61, 0x72], tool: 'tar -xf', at: 257, scan: false }, // ustar
  { kind: 'gzip', magic: [0x1f, 0x8b], tool: 'binwalk -e / unblob' },
  { kind: 'bzip2', magic: [0x42, 0x5a, 0x68], tool: 'bzip2 -d / binwalk -e' }, // BZh
  { kind: 'lzma', magic: [0x5d, 0x00, 0x00, 0x80, 0x00], tool: 'xz --format=lzma -d' }, // common .lzma props (lc=3,lp=0,pb=2)
  { kind: 'lz4', magic: [0x04, 0x22, 0x4d, 0x18], tool: 'lz4 -d' },
  { kind: 'lz4', magic: [0x02, 0x21, 0x4c, 0x18], tool: 'lz4 -d (legacy)' },
  { kind: 'zstd', magic: [0x28, 0xb5, 0x2f, 0xfd], tool: 'zstd -d' },
  { kind: 'lzop', magic: [0x89, 0x4c, 0x5a, 0x4f], tool: 'lzop -d' },
  { kind: 'xz', magic: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00], tool: 'unblob' },
  { kind: 'zip', magic: [0x50, 0x4b, 0x03, 0x04], tool: 'unzip' },
  { kind: 'elf', magic: [0x7f, 0x45, 0x4c, 0x46], tool: 'readelf (static analysis input)' },
];

const SCAN_WINDOW = 64 * 1024;

function matchAt(buf: Uint8Array, off: number, magic: number[]): boolean {
  if (off < 0 || off + magic.length > buf.length) return false;
  for (let i = 0; i < magic.length; i++) if (buf[off + i] !== magic[i]) return false;
  return true;
}

export function detectContainers(buf: Uint8Array): ContainerHit[] {
  const hits: ContainerHit[] = [];
  const seen = new Set<string>();
  const end = Math.min(buf.length, SCAN_WINDOW);
  for (const def of MAGICS) {
    const { kind, magic, tool } = def;
    if (seen.has(kind)) continue;
    const fixed = def.at !== undefined ? [def.at, ...(def.altAt ?? [])] : [];
    let found: number | null = null;
    for (const off of fixed) {
      if (matchAt(buf, off, magic)) {
        found = off;
        break;
      }
    }
    if (found === null && def.scan !== false) {
      for (let off = 0; off + magic.length <= end; off++) {
        if (matchAt(buf, off, magic)) {
          found = off;
          break;
        }
      }
    }
    if (found !== null && !seen.has(kind)) {
      seen.add(kind);
      hits.push({ kind, offset: found, tool });
    }
  }
  return hits.sort((a, b) => a.offset - b.offset || a.kind.localeCompare(b.kind));
}

// ---- Pure-TS filesystem superblock probes (read-only, bounded, honest) ----
// These decode only fixed header fields that are well specified. They never
// claim to extract a filesystem; they give the analyst real size/version/
// compression facts when native extractors (binwalk/unblob) are unavailable.

export type FilesystemProbe = {
  kind: ContainerKind;
  offset: number;
  label: string;
  detail: string;
  bytes?: number | null;
  files?: number | null;
  compression?: string | null;
  version?: string | null;
};

function u16(buf: Uint8Array, off: number, le: boolean): number {
  if (off + 2 > buf.length) return 0;
  return le ? buf[off] | (buf[off + 1] << 8) : (buf[off] << 8) | buf[off + 1];
}
function u32(buf: Uint8Array, off: number, le: boolean): number {
  if (off + 4 > buf.length) return 0;
  return le
    ? (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0
    : ((buf[off] << 24) | (buf[off + 1] << 16) | (buf[off + 2] << 8) | buf[off + 3]) >>> 0;
}
function ascii(buf: Uint8Array, off: number, len: number): string {
  let s = '';
  const end = Math.min(buf.length, off + len);
  for (let i = off; i < end; i++) {
    const b = buf[i];
    if (b === 0) break;
    if (b >= 0x20 && b <= 0x7e) s += String.fromCharCode(b);
  }
  return s.trim();
}
function u64(buf: Uint8Array, off: number, le: boolean): number {
  const lo = u32(buf, off + (le ? 0 : 4), le);
  const hi = u32(buf, off + (le ? 4 : 0), le);
  return hi * 0x1_0000_0000 + lo;
}

const SQUASHFS_COMP: Record<number, string> = {
  1: 'gzip',
  2: 'lzma',
  3: 'lzo',
  4: 'xz',
  5: 'lz4',
  6: 'zstd',
};

export function probeFilesystem(buf: Uint8Array, hit: Pick<ContainerHit, 'kind' | 'offset'>): FilesystemProbe {
  const { kind, offset } = hit;
  if (kind === 'squashfs') {
    const le = matchAt(buf, offset, [0x68, 0x73, 0x71, 0x73]);
    if (le) {
      // squashfs_super_block (LE): magic(4) inodes(4) mkfs_time(4) block_size(4)
      // fragments(4) compression(2) block_log(2) flags(2) no_ids(2) s_major(2) s_minor(2)
      const inodes = u32(buf, offset + 4, true);
      const bytes = u64(buf, offset + 40, true);
      const compId = u16(buf, offset + 20, true);
      const major = u16(buf, offset + 28, true);
      const minor = u16(buf, offset + 30, true);
      const compression = SQUASHFS_COMP[compId] ?? `id:${compId}`;
      return {
        kind,
        offset,
        label: 'SquashFS',
        detail: `SquashFS ${major}.${minor} · ${compression} · ${inodes} inode(s) · ${bytes ? `${Math.round(bytes / 1024)} KiB` : 'size unknown'}`,
        bytes: bytes || null,
        files: inodes || null,
        compression,
        version: `${major}.${minor}`,
      };
    }
    return { kind, offset, label: 'SquashFS (big-endian)', detail: 'SquashFS big-endian superblock detected; extraction delegated to sasquatch.' };
  }
  if (kind === 'cramfs') {
    // struct cramfs_super: magic(4) size(4) flags(4) future(4) signature(16) fsid...
    // cramfs_info at 32: crc(4) edition(4) blocks(4) files(4) name(16)
    const size = u32(buf, offset + 4, true);
    const files = u32(buf, offset + 44, true);
    const blocks = u32(buf, offset + 40, true);
    const name = ascii(buf, offset + 48, 16);
    return {
      kind,
      offset,
      label: 'CramFS',
      detail: `CramFS${name ? ` "${name}"` : ''} · ${files} file(s) · ${blocks} block(s) · ${Math.round(size / 1024)} KiB`,
      bytes: size || null,
      files: files || null,
      compression: 'zlib',
      version: 'cramfs',
    };
  }
  if (kind === 'romfs') {
    // romfs_super_block: "-rom1fs-"(8) full_size(4 BE) checksum(4) volume_name(16)
    const size = u32(buf, offset + 8, false);
    const name = ascii(buf, offset + 16, 16);
    return {
      kind,
      offset,
      label: 'ROMFS',
      detail: `ROMFS${name ? ` "${name}"` : ''} · ${Math.round(size / 1024)} KiB (uncompressed)`,
      bytes: size || null,
      files: null,
      compression: 'none',
      version: 'romfs',
    };
  }
  if (kind === 'ext') {
    // The detector matches s_magic at superblock+0x38 (absolute 0x438 for a
    // 1 KiB boot block), so field reads are relative to the superblock base.
    const sb = Math.max(0, offset - 0x38);
    const blocks = u32(buf, sb + 4, true);
    const logBlock = u32(buf, sb + 24, true);
    const inodes = u32(buf, sb + 0, true);
    const state = u16(buf, sb + 58, true);
    const blockSize = 1024 << (logBlock & 0x1f);
    const bytes = blocks * blockSize;
    return {
      kind,
      offset,
      label: 'ext2/3/4',
      detail: `ext superblock · ${inodes} inode(s) · ${blockSize} B blocks · ${blocks} block(s) · ${Math.round(bytes / (1024 * 1024))} MiB${state === 1 ? ' · clean' : ''}`,
      bytes: bytes || null,
      files: inodes || null,
      compression: 'none',
      version: 'ext',
    };
  }
  if (kind === 'erofs') {
    // erofs_super_block: magic(4) checksum(4) feature_compat(4) blkszbits(1) sb_extslots(1) root_nid(2) inos(8) build_time(8) ...
    const blkszBits = buf[offset + 12] ?? 12;
    const inos = u16(buf, offset + 14, true);
    return {
      kind,
      offset,
      label: 'EROFS',
      detail: `EROFS read-only fs · ${1 << Math.min(20, blkszBits)} B blocks · ${inos} inode(s)`,
      bytes: null,
      files: inos || null,
      compression: 'lz4/lzma',
      version: 'erofs',
    };
  }
  if (kind === 'tar') {
    const name = ascii(buf, offset - 257, 100);
    return {
      kind,
      offset,
      label: 'POSIX tar',
      detail: `tar archive (ustar) first entry${name ? ` "${name}"` : ''}`,
      compression: 'none',
      version: 'ustar',
    };
  }
  if (kind === 'cpio') {
    return { kind, offset, label: 'cpio archive', detail: 'cpio (initramfs) archive detected; use cpio -idmv or unblob', compression: 'none' };
  }
  if (kind === 'iso9660') {
    return { kind, offset, label: 'ISO 9660', detail: 'ISO 9660 volume descriptor at 0x8001', compression: 'none' };
  }
  if (kind === 'fit-dtb') {
    const totalsize = u32(buf, offset + 4, false);
    return { kind, offset, label: 'Flattened Device Tree / FIT', detail: `FDT blob${totalsize ? ` · ${totalsize} bytes` : ''} (boot config or FIT firmware bundle)`, bytes: totalsize || null };
  }
  if (kind === 'ubi' || kind === 'ubifs') {
    return { kind, offset, label: kind === 'ubi' ? 'UBI' : 'UBIFS', detail: `${kind.toUpperCase()} flash volume header detected`, compression: null };
  }
  return { kind, offset, label: kind.toUpperCase(), detail: `${kind} container signature at 0x${offset.toString(16)}` };
}

export type UnpackPlan = {
  hits: ContainerHit[];
  extraction: string[]; // ordered tool invocations the containerized worker attempts
  extractable: boolean;
  filesystems: FilesystemProbe[];
};

export function planUnpack(buf: Uint8Array): UnpackPlan {
  const hits = detectContainers(buf);
  const filesystems = hits
    .filter((h) => ['squashfs', 'cramfs', 'romfs', 'ext', 'erofs', 'tar', 'cpio', 'iso9660', 'fit-dtb', 'ubi', 'ubifs'].includes(h.kind))
    .map((h) => probeFilesystem(buf, h));
  return {
    hits,
    extraction: hits.map((h) => `${h.tool}  # ${h.kind} @0x${h.offset.toString(16)}`),
    extractable: hits.length > 0,
    filesystems,
  };
}

export type NativeUnpackResult = {
  executed: boolean;
  tool: 'binwalk' | 'unblob' | 'none';
  extractedFiles: string[];
  note: string;
};

// Opt-in isolated native extraction (`NATIVE_UNPACK=1`). Runs binwalk/unblob in
// an ephemeral temp directory with shell disabled and cleans up immediately.
export async function executeNativeUnpack(buf: Uint8Array, tool: 'binwalk' | 'unblob' | 'none' = 'none'): Promise<NativeUnpackResult> {
  if (process.env.NATIVE_UNPACK !== '1' || tool === 'none') {
    return {
      executed: false,
      tool: 'none',
      extractedFiles: [],
      note: 'native extraction is opt-in (set NATIVE_UNPACK=1 inside isolated worker pods)',
    };
  }
  let dir = '';
  try {
    dir = await mkdtemp(join(tmpdir(), 'sf-unpack-'));
    const imgPath = join(dir, 'firmware.bin');
    const outDir = join(dir, 'out');
    await writeFile(imgPath, buf);
    const args = tool === 'binwalk' ? ['-e', '--directory', outDir, imgPath] : ['--extract-dir', outDir, imgPath];
    await execFileAsync(tool, args, { timeout: 25_000, maxBuffer: 4 * 1024 * 1024 });
    const entries = await readdir(outDir).catch(() => []);
    return { executed: true, tool, extractedFiles: entries.slice(0, 100), note: `extracted ${entries.length} entry/entries via ${tool}` };
  } catch (e) {
    return { executed: false, tool, extractedFiles: [], note: `native unpack failed: ${(e as Error).message}` };
  } finally {
    if (dir) await rm(dir, { recursive: true, force: true }).catch(() => {});
  }
}
