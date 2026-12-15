// Binary Intelligence & Attack-Surface Profiler.
// Extracts RTOS/framework/toolchain fingerprints, weak cryptography primitives,
// embedded network service/URL exposure, and exploitability posture purely from
// real firmware bytes and carved strings (zero fabricated findings).
import type { ElfHardening, ElfInfo, EntropySummary } from './binary.js';
import type { SbomComponent } from './sbom.js';
import type { SinkHit } from './static.js';
import type { ProcessMetadata } from './zeroDayHeuristic.js';

export type BinaryIntelProfile = {
  frameworks: string[];
  toolchains: string[];
  weakCrypto: string[];
  networkExposure: string[];
  attackSurfaceScore: number; // 0..100 composite exposure score
  exploitMitigationPosture: 'hardened' | 'partial' | 'unhardened' | 'unknown';
  recommendations: string[];
  process?: ProcessMetadata;
};

const FRAMEWORK_RULES: { name: string; re: RegExp }[] = [
  { name: 'OpenWrt', re: /\bopenwrt\b/i },
  { name: 'Buildroot', re: /\bbuildroot\b/i },
  { name: 'Yocto/Poky', re: /\b(?:yocto|poky)\b/i },
  { name: 'FreeRTOS', re: /\bfreertos\b/i },
  { name: 'Zephyr RTOS', re: /\bzephyr\b/i },
  { name: 'VxWorks', re: /\bvxworks\b/i },
  { name: 'NuttX', re: /\bnuttx\b/i },
  { name: 'U-Boot', re: /\bu-?boot\b/i },
  { name: 'BusyBox', re: /\bbusybox\b/i },
];

const TOOLCHAIN_RULES: { name: string; re: RegExp }[] = [
  { name: 'GCC', re: /\bGCC:\s{1,8}\([^)]{1,64}\)\s{0,8}[\d.]+/i },
  { name: 'Clang/LLVM', re: /\b(?:clang|llvm)\s+version\s+[\d.]+/i },
  { name: 'musl libc', re: /\bmusl\b/i },
  { name: 'uClibc', re: /\buclibc\b/i },
  { name: 'glibc', re: /\bGLIBC_[\d.]+/ },
];

const WEAK_CRYPTO_RULES: { id: string; re: RegExp }[] = [
  { id: 'MD5', re: /\b(?:MD5_Init|MD5_Update|md5sum|EVP_md5)\b/ },
  { id: 'RC4', re: /\b(?:RC4_set_key|EVP_rc4|ARC4)\b/i },
  { id: 'DES/3DES', re: /\b(?:DES_ecb_encrypt|EVP_des_ecb|DES_cbc)\b/ },
  { id: 'SHA1-sign', re: /\b(?:SHA1_Init|EVP_sha1)\b/ },
  { id: 'ECB-mode', re: /\bAES_ecb_encrypt|EVP_aes_\d+_ecb\b/ },
  { id: 'srand-prng', re: /\bsrand\s*\(/ },
];

const NET_EXPOSURE_RULES: { id: string; re: RegExp }[] = [
  { id: 'http-cleartext-url', re: /http:\/\/[a-z0-9.-]+(?::\d+)?/i },
  { id: 'telnet-daemon', re: /\btelnetd\b/i },
  { id: 'ftp-daemon', re: /\b(?:ftpd|vsftpd|tftpd)\b/i },
  { id: 'mqtt-broker-client', re: /\b(?:mosquitto|mqtt:\/\/|paho)\b/i },
  { id: 'upnp-ssdp', re: /\b(?:upnp|miniupnpd|ssdp)\b/i },
  { id: 'snmp-v1-v2', re: /\b(?:snmpd|rocommunity|rwcommunity|snmp_community)\b/i },
];

export function analyzeBinaryIntelligence(input: {
  text: string;
  elf?: ElfInfo | { valid: false; reason: string };
  hardening?: ElfHardening | null;
  entropy?: EntropySummary;
  sinks?: SinkHit[];
  sbom?: SbomComponent[];
}): BinaryIntelProfile {
  const { text, hardening, entropy, sinks = [], sbom = [] } = input;

  const frameworks = FRAMEWORK_RULES.filter((r) => r.re.test(text)).map((r) => r.name);
  const toolchains = TOOLCHAIN_RULES.filter((r) => r.re.test(text)).map((r) => r.name);
  const weakCrypto = WEAK_CRYPTO_RULES.filter((r) => r.re.test(text)).map((r) => r.id);
  const networkExposure = NET_EXPOSURE_RULES.filter((r) => r.re.test(text)).map((r) => r.id);

  let posture: BinaryIntelProfile['exploitMitigationPosture'] = 'unknown';
  if (hardening) {
    if (hardening.issues.length === 0) posture = 'hardened';
    else if (hardening.issues.length >= 2) posture = 'unhardened';
    else posture = 'partial';
  }

  let score = 0;
  if (hardening) score += hardening.issues.length * 14;
  if (entropy?.suspiciousPacking) score += 18;
  score += Math.min(28, sinks.length * 7);
  score += Math.min(24, weakCrypto.length * 8);
  score += Math.min(24, networkExposure.length * 8);
  if (sbom.some((c) => c.version !== 'unknown')) score += 4;
  const attackSurfaceScore = Math.min(100, score);

  const recommendations: string[] = [];
  if (hardening?.issues.length) recommendations.push(`Enable missing ELF mitigations: ${hardening.issues.join('; ')}`);
  if (weakCrypto.length) recommendations.push(`Replace deprecated cryptography (${weakCrypto.join(', ')}) with AES-GCM / ChaCha20-Poly1305 and SHA-256.`);
  if (networkExposure.length) recommendations.push(`Audit embedded network surfaces (${networkExposure.join(', ')}) and enforce mTLS.`);
  if (entropy?.suspiciousPacking) recommendations.push(`Inspect ${entropy.highEntropyRegions} high-entropy region(s) for packed/obfuscated stages.`);
  if (sinks.length) recommendations.push(`Replace memory-unsafe sinks (${sinks.slice(0, 4).map((s) => s.sink).join(', ')}) with bounded alternatives.`);

  const inputsAnalyzed: string[] = [`text(${text.length} chars)`];
  if (input.elf && 'valid' in input.elf && input.elf.valid) inputsAnalyzed.push(`elf(${input.elf.machine}/${input.elf.bits}-bit)`);
  if (hardening) inputsAnalyzed.push('elf-hardening');
  if (entropy) inputsAnalyzed.push(`entropy(${entropy.windowsScanned} windows)`);
  if (sinks.length > 0) inputsAnalyzed.push(`sinks(${sinks.length})`);
  if (sbom.length > 0) inputsAnalyzed.push(`sbom(${sbom.length})`);

  return {
    frameworks,
    toolchains,
    weakCrypto,
    networkExposure,
    attackSurfaceScore,
    exploitMitigationPosture: posture,
    recommendations,
    process: {
      stage: 'binary-intel',
      algorithm: 'RTOS/toolchain/crypto/network signature profiler + ELF mitigation posture scorer',
      inputsAnalyzed,
      checksExecuted: FRAMEWORK_RULES.length + TOOLCHAIN_RULES.length + WEAK_CRYPTO_RULES.length + NET_EXPOSURE_RULES.length,
      decisionRule:
        'Aggregates ELF hardening gaps, high-entropy packing flags, unsafe sink density, weak crypto primitives, and network exposure into a 0..100 attackSurfaceScore.',
    },
  };
}
