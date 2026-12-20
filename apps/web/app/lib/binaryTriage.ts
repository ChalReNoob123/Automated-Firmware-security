// Client-side pre-upload firmware binary triage (runs 100% locally in browser
// using WebCrypto SHA-256 + typed-array scans — zero server round-trip required).

export type EntropyWindow = {
  offset: number;
  length: number;
  entropy: number;
};

export type TriageFormatInfo = {
  format: string;
  arch: string | null;
  bits: 32 | 64 | null;
  endian: 'LE' | 'BE' | null;
  details: string;
};

export type TriageFlag = {
  severity: 'critical' | 'high' | 'medium' | 'info';
  category: 'magic' | 'entropy' | 'sink' | 'secret' | 'component' | 'service';
  title: string;
  evidence: string;
};

export type BinaryTriageReport = {
  fileName: string;
  bytes: number;
  sha256: string;
  elapsedMs: number;
  magicHex: string;
  detected: TriageFormatInfo;
  overallEntropy: number;
  highEntropyWindows: number;
  packedSuspected: boolean;
  entropyWindows: EntropyWindow[];
  asciiStringCount: number;
  components: string[];
  dangerousSinks: { symbol: string; count: number }[];
  secretHints: { kind: string; count: number }[];
  serviceHints: string[];
  flags: TriageFlag[];
};

const MAX_SCAN_BYTES = 16 * 1024 * 1024;
const MAX_ENTROPY_WINDOWS = 48;
const MAX_STRING_BYTES = 4 * 1024 * 1024;

const ELF_MACHINES: Record<number, string> = {
  0x03: 'x86',
  0x08: 'MIPS',
  0x14: 'PowerPC',
  0x28: 'ARM',
  0x3e: 'x86_64',
  0xb7: 'AArch64',
  0xf3: 'RISC-V',
};

const DANGEROUS_SINKS = [
  'strcpy',
  'strcat',
  'sprintf',
  'vsprintf',
  'gets',
  'system',
  'popen',
  'execve',
  'mktemp',
  'scanf',
];

const SECRET_PATTERNS: Array<{ kind: string; re: RegExp }> = [
  { kind: 'PEM Private Key', re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g },
  { kind: 'AWS Access Key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { kind: 'Hardcoded password assignment', re: /\b(?:password|passwd|pwd)\s*[:=]\s*["']?[^\s"']{4,}/gi },
  { kind: 'Bearer / API token hint', re: /\b(?:api[_-]?key|auth[_-]?token|secret[_-]?key)\s*[:=]\s*["']?[A-Za-z0-9._\-]{8,}/gi },
];

const COMPONENT_RE = /\b(OpenSSL|BusyBox|dropbear|uClibc|glibc|musl|libcurl|curl|mbedTLS|wolfSSL|FreeRTOS|Zephyr|U-Boot|dnsmasq|hostapd|mosquitto|SQLite|zlib)\s*[\/ _v-]?\s*(\d+\.\d+(?:\.\d+[a-z0-9]*)?)?/gi;
const SERVICE_RE = /\b(telnetd|sshd|httpd|uhttpd|boa|mini_httpd|vsftpd|ftpd|snmpd|tftpd|adbd|rtsp|onvif|mqtt|modbus)\b/gi;

function shannonEntropy(bytes: Uint8Array, start: number, len: number): number {
  if (len <= 0) return 0;
  const counts = new Uint32Array(256);
  const end = start + len;
  for (let i = start; i < end; i++) counts[bytes[i]]++;
  let h = 0;
  const inv = 1 / len;
  for (let i = 0; i < 256; i++) {
    const c = counts[i];
    if (c === 0) continue;
    const p = c * inv;
    h -= p * Math.log2(p);
  }
  return Math.round(h * 100) / 100;
}

function toHex(bytes: Uint8Array, count: number): string {
  const lim = Math.min(bytes.length, count);
  let out = '';
  for (let i = 0; i < lim; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
    if (i < lim - 1) out += ' ';
  }
  return out;
}

function detectFormat(bytes: Uint8Array): TriageFormatInfo {
  if (bytes.length >= 20 && bytes[0] === 0x7f && bytes[1] === 0x45 && bytes[2] === 0x4c && bytes[3] === 0x46) {
    const bits: 32 | 64 | null = bytes[4] === 1 ? 32 : bytes[4] === 2 ? 64 : null;
    const endian: 'LE' | 'BE' | null = bytes[5] === 1 ? 'LE' : bytes[5] === 2 ? 'BE' : null;
    const eMachine = endian === 'BE' ? (bytes[18] << 8) | bytes[19] : bytes[18] | (bytes[19] << 8);
    const arch = ELF_MACHINES[eMachine] ?? `EM_0x${eMachine.toString(16)}`;
    return {
      format: 'ELF executable / firmware object',
      arch,
      bits,
      endian,
      details: `${arch}${bits ? ` ${bits}-bit` : ''}${endian ? ` ${endian}` : ''}`,
    };
  }
  if (bytes.length >= 4 && bytes[0] === 0x68 && bytes[1] === 0x73 && bytes[2] === 0x71 && bytes[3] === 0x73) {
    return { format: 'SquashFS (LE)', arch: null, bits: null, endian: 'LE', details: 'Embedded Linux root filesystem image' };
  }
  if (bytes.length >= 4 && bytes[0] === 0x73 && bytes[1] === 0x71 && bytes[2] === 0x73 && bytes[3] === 0x68) {
    return { format: 'SquashFS (BE)', arch: null, bits: null, endian: 'BE', details: 'Big-endian embedded Linux root filesystem' };
  }
  if (bytes.length >= 4 && bytes[0] === 0x27 && bytes[1] === 0x05 && bytes[2] === 0x19 && bytes[3] === 0x56) {
    return { format: 'U-Boot uImage', arch: null, bits: null, endian: 'BE', details: 'Legacy U-Boot kernel/ramdisk wrapper' };
  }
  if (bytes.length >= 4 && bytes[0] === 0xd0 && bytes[1] === 0x0d && bytes[2] === 0xfe && bytes[3] === 0xed) {
    return { format: 'Flattened Device Tree / FIT', arch: null, bits: null, endian: 'BE', details: 'DTB or U-Boot FIT signed image container' };
  }
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) {
    return { format: 'gzip archive', arch: null, bits: null, endian: null, details: 'Compressed stream (pipeline enforces 64 MB bomb guard)' };
  }
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    return { format: 'ZIP / APK / JAR archive', arch: null, bits: null, endian: null, details: 'Container archive — inspect manifest & nested native libs' };
  }
  if (bytes.length >= 4 && bytes[0] === 0x4d && bytes[1] === 0x5a) {
    return { format: 'PE / DOS image', arch: null, bits: null, endian: 'LE', details: 'Windows / UEFI executable header' };
  }
  if (bytes.length >= 6 && bytes[0] === 0x30 && bytes[1] === 0x37 && bytes[2] === 0x30 && bytes[3] === 0x37 && bytes[4] === 0x30 && bytes[5] === 0x31) {
    return { format: 'CPIO newc archive', arch: null, bits: null, endian: null, details: 'Initramfs rootfs archive' };
  }
  return { format: 'Raw / custom binary blob', arch: null, bits: null, endian: null, details: 'No standard header at offset 0 — inspect entropy & strings' };
}

function extractPrintableText(bytes: Uint8Array): { text: string; count: number } {
  const limit = Math.min(bytes.length, MAX_STRING_BYTES);
  const chunks: string[] = [];
  let start = -1;
  let count = 0;
  for (let i = 0; i <= limit; i++) {
    const b = i < limit ? bytes[i] : 0;
    const printable = b >= 0x20 && b <= 0x7e;
    if (printable) {
      if (start === -1) start = i;
    } else if (start !== -1) {
      const len = i - start;
      if (len >= 4) {
        count++;
        if (chunks.length < 4000) {
          let s = '';
          const take = Math.min(len, 160);
          for (let j = start; j < start + take; j++) s += String.fromCharCode(bytes[j]);
          chunks.push(s);
        }
      }
      start = -1;
    }
  }
  return { text: chunks.join('\n'), count };
}

async function computeSha256(buf: ArrayBuffer): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle?.digest) {
    const digest = await crypto.subtle.digest('SHA-256', buf);
    const out = new Uint8Array(digest);
    let hex = '';
    for (let i = 0; i < out.length; i++) hex += out[i].toString(16).padStart(2, '0');
    return hex;
  }
  return 'webcrypto-unavailable';
}

export async function runLocalBinaryTriage(fileName: string, buffer: ArrayBuffer): Promise<BinaryTriageReport> {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const safeBuf = buffer.byteLength > MAX_SCAN_BYTES ? buffer.slice(0, MAX_SCAN_BYTES) : buffer;
  const bytes = new Uint8Array(safeBuf);
  const [sha256] = await Promise.all([computeSha256(buffer)]);
  const detected = detectFormat(bytes);
  const overallEntropy = shannonEntropy(bytes, 0, bytes.length);

  const windowCount = bytes.length < 512 ? 1 : Math.min(MAX_ENTROPY_WINDOWS, Math.max(8, Math.ceil(bytes.length / 65536)));
  const windowSize = Math.max(1, Math.ceil(bytes.length / windowCount));
  const entropyWindows: EntropyWindow[] = [];
  let highEntropyWindows = 0;
  for (let i = 0; i < bytes.length; i += windowSize) {
    const len = Math.min(windowSize, bytes.length - i);
    const e = shannonEntropy(bytes, i, len);
    if (e >= 7.2) highEntropyWindows++;
    entropyWindows.push({ offset: i, length: len, entropy: e });
  }
  const packedSuspected = overallEntropy >= 7.35 || (entropyWindows.length >= 4 && highEntropyWindows / entropyWindows.length >= 0.45);

  const { text, count: asciiStringCount } = extractPrintableText(bytes);

  const compSet = new Set<string>();
  let m: RegExpExecArray | null;
  COMPONENT_RE.lastIndex = 0;
  while ((m = COMPONENT_RE.exec(text)) !== null) {
    const label = m[2] ? `${m[1]} ${m[2]}` : m[1];
    compSet.add(label);
    if (compSet.size >= 16) break;
  }

  const svcSet = new Set<string>();
  SERVICE_RE.lastIndex = 0;
  while ((m = SERVICE_RE.exec(text)) !== null) {
    svcSet.add(m[1].toLowerCase());
    if (svcSet.size >= 16) break;
  }

  const dangerousSinks: { symbol: string; count: number }[] = [];
  for (const sym of DANGEROUS_SINKS) {
    const re = new RegExp(`\\b${sym}\\b`, 'g');
    const hits = text.match(re)?.length ?? 0;
    if (hits > 0) dangerousSinks.push({ symbol: sym, count: hits });
  }
  dangerousSinks.sort((a, b) => b.count - a.count);

  const secretHints: { kind: string; count: number }[] = [];
  for (const pat of SECRET_PATTERNS) {
    pat.re.lastIndex = 0;
    const hits = text.match(pat.re)?.length ?? 0;
    if (hits > 0) secretHints.push({ kind: pat.kind, count: hits });
  }

  const flags: TriageFlag[] = [];
  if (detected.format.includes('ELF')) {
    flags.push({ severity: 'info', category: 'magic', title: `ELF header parsed (${detected.details})`, evidence: `magic ${toHex(bytes, 8)}` });
  } else if (detected.format.includes('Raw')) {
    flags.push({ severity: 'medium', category: 'magic', title: 'Unrecognized container header at offset 0', evidence: `magic ${toHex(bytes, 8)}` });
  }
  if (packedSuspected) {
    flags.push({
      severity: 'high',
      category: 'entropy',
      title: 'High entropy — possible packing or firmware encryption',
      evidence: `overall ${overallEntropy}/8.0 · ${highEntropyWindows}/${entropyWindows.length} windows ≥ 7.2`,
    });
  }
  for (const s of secretHints) {
    flags.push({
      severity: s.kind.includes('Private Key') || s.kind.includes('AWS') ? 'critical' : 'high',
      category: 'secret',
      title: `${s.kind} string indicator detected`,
      evidence: `${s.count} match(es) in printable ASCII preview`,
    });
  }
  if (dangerousSinks.length > 0) {
    flags.push({
      severity: dangerousSinks.some((d) => d.symbol === 'gets' || d.symbol === 'system' || d.symbol === 'strcpy') ? 'high' : 'medium',
      category: 'sink',
      title: `${dangerousSinks.length} unsafe libc/exec sink name(s) carved`,
      evidence: dangerousSinks.slice(0, 6).map((d) => `${d.symbol}(${d.count})`).join(', '),
    });
  }
  const riskyServices = [...svcSet].filter((s) => ['telnetd', 'ftpd', 'tftpd', 'adbd', 'http'].some((r) => s.includes(r)));
  if (riskyServices.length > 0) {
    flags.push({
      severity: 'medium',
      category: 'service',
      title: 'Legacy / debug daemon strings present',
      evidence: riskyServices.join(', '),
    });
  }
  if (compSet.size > 0) {
    flags.push({
      severity: 'info',
      category: 'component',
      title: `${compSet.size} embedded component banner(s) seen pre-upload`,
      evidence: [...compSet].slice(0, 6).join(', '),
    });
  }

  const elapsedMs = Math.round(((typeof performance !== 'undefined' ? performance.now() : Date.now()) - t0) * 10) / 10;

  return {
    fileName,
    bytes: buffer.byteLength,
    sha256,
    elapsedMs,
    magicHex: toHex(bytes, 16),
    detected,
    overallEntropy,
    highEntropyWindows,
    packedSuspected,
    entropyWindows,
    asciiStringCount,
    components: [...compSet],
    dangerousSinks,
    secretHints,
    serviceHints: [...svcSet],
    flags,
  };
}

export function buildIntakeMarkdownReport(params: {
  fileName: string;
  version: string;
  triage: BinaryTriageReport | null;
  firmwareId?: string;
  sha256?: string;
  bytes?: number;
  run?: {
    status: string;
    findingsCount?: number;
    findings?: { id: string; title: string; confidence: string; priority: number }[];
    artifacts?: {
      entropy?: { overallEntropy: number; highEntropyRegions: number; suspiciousPacking: boolean };
      hardening?: { pie: boolean; nxStack: boolean | null; relro: boolean; issues: string[] } | null;
      sbomComponents?: { name: string; version: string }[];
      executiveSummary?: { overallRiskScore: number; grade: string; topActions: string[] };
      zeroDayHeuristics?: { riskScore: number; factors: { cwe: string; severity: string; title: string; remediation: string }[] };
    };
  } | null;
}): string {
  const lines: string[] = [
    `# SentinelForge Firmware Intake Report`,
    ``,
    `- **Image:** \`${params.fileName}\``,
    `- **Version:** \`${params.version || 'unspecified'}\``,
    `- **Size:** ${params.bytes ?? params.triage?.bytes ?? 0} bytes`,
    `- **SHA-256:** \`${params.sha256 || params.triage?.sha256 || 'n/a'}\``,
  ];
  if (params.firmwareId) lines.push(`- **Firmware ID:** \`${params.firmwareId}\``);
  if (params.triage) {
    lines.push(
      ``,
      `## Local Pre-Upload Triage`,
      `- **Format:** ${params.triage.detected.format} (${params.triage.detected.details})`,
      `- **Magic:** \`${params.triage.magicHex}\``,
      `- **Overall Entropy:** ${params.triage.overallEntropy}/8.0 (${params.triage.packedSuspected ? 'packing/encryption suspected' : 'normal'})`,
      `- **Strings Scanned:** ${params.triage.asciiStringCount}`,
      `- **Scan Time:** ${params.triage.elapsedMs} ms`,
    );
    if (params.triage.flags.length) {
      lines.push(``, `### Pre-Upload Flags`);
      for (const f of params.triage.flags) {
        lines.push(`- **[${f.severity.toUpperCase()}]** ${f.title} — ${f.evidence}`);
      }
    }
  }
  if (params.run) {
    lines.push(``, `## Server Pipeline Result (${params.run.status.toUpperCase()})`);
    const ex = params.run.artifacts?.executiveSummary;
    if (ex) {
      lines.push(`- **Executive Grade:** ${ex.grade} (risk ${ex.overallRiskScore}/100)`);
    }
    if (params.run.artifacts?.hardening) {
      const h = params.run.artifacts.hardening;
      lines.push(`- **ELF Hardening:** PIE=${String(h.pie)} NX=${String(h.nxStack)} RELRO=${String(h.relro)}`);
    }
    if (params.run.artifacts?.sbomComponents?.length) {
      lines.push(`- **SBOM Components:** ${params.run.artifacts.sbomComponents.map((c) => `${c.name}@${c.version}`).join(', ')}`);
    }
    if (params.run.artifacts?.zeroDayHeuristics?.factors?.length) {
      lines.push(``, `### Zero-Day Heuristic Factors`);
      for (const fac of params.run.artifacts.zeroDayHeuristics.factors) {
        lines.push(`- **[${fac.severity.toUpperCase()}] ${fac.cwe}** ${fac.title} — Fix: ${fac.remediation}`);
      }
    }
    if (params.run.findings?.length) {
      lines.push(``, `### Persisted Findings (${params.run.findings.length})`);
      for (const f of params.run.findings) {
        lines.push(`- **P${f.priority} [${f.confidence}]** ${f.title} (\`/findings/${f.id}\`)`);
      }
    }
  }
  return lines.join('\n');
}
