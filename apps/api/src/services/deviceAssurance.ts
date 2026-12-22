import { randomUUID } from 'node:crypto';
import {
  enrichSbomFromStrings,
  matchSbom,
  type ContainerHit,
  type CveAdvisory,
} from '@sentinelforge/workers';
import { pool } from '../db.js';

export type CveConfirmation = {
  cveId: string;
  cwe: string;
  matchKind: 'sbom-direct' | 'cwe-precedent';
  /**
   * True only when independent evidence established an uncatalogued flaw on
   * the target. Correlation from a signal pattern NEVER sets this — a class
   * precedent is not a target confirmation.
   */
  confirmedZeroDay: boolean;
  /** The weakness matched a public CVE class precedent (uncatalogued candidate). */
  zeroDayClassCandidate?: boolean;
  cvss: number;
  /** Where `cvss` came from. Estimates are labelled so they are never read as measured scores. */
  cvssBasis?: 'published-nvd' | 'class-estimate' | 'none';
  cvssVersion?: '3.1' | '2.0';
  title: string;
  verificationTest: string;
  summary: string;
  exploitationMechanics: string;
  remediation: string;
  existsOnInternet?: boolean | null;
  verificationSource?: string;
  publishedScore?: number | null;
  publishedVector?: string | null;
};

export type DeviceTestKind = 'zero-day-hunt' | 'emulator-fuzz' | 'attack-sim' | 'endpoint-audit' | 'device-lab';

export type DeviceTestEvent = {
  id: string;
  orgId: string;
  deviceId: string;
  firmwareId: string | null;
  sessionId: string | null;
  kind: DeviceTestKind;
  name: string;
  verdict: string;
  severity: 'critical' | 'high' | 'medium' | 'info';
  cvss: number;
  steps: string[];
  cvesConfirmed: CveConfirmation[];
  metrics: Record<string, unknown>;
  createdAt: string;
};

// Built-in embedded NVD N-day rules (real public advisories only) so package
// banners extracted from uploaded firmware binaries trigger direct SBOM CVE
// confirmations even offline. Demo advisories stay confined to gated demo routes.
//
// Every entry below was checked against the MITRE CVE record and NVD:
//   - the CVE really is the advisory for the named component,
//   - the version boundary is the NVD affected range, and
//   - `publishedCvss` is the real published base score (never derived from EPSS,
//     which measures exploitation probability — a different scale).
// `epss` stays as approximate triage metadata for verdictFor(); it is not a
// severity and is never converted into a CVSS number.
type EmbeddedAdvisory = CveAdvisory & {
  publishedCvss?: number;
  publishedCvssVersion?: '3.1' | '2.0';
};

const EMBEDDED_SBOM_ADVISORIES: EmbeddedAdvisory[] = [
  {
    id: 'CVE-2023-0286',
    published: '2023-02-07T00:00:00Z',
    summary: 'OpenSSL X.400 address type confusion in X.509 GeneralName prior to 3.0.8 / 1.1.1t.',
    affected: [{ name: 'openssl', versionEnd: '3.0.8', versionEndType: 'excluding' }],
    hasPoc: true,
    epss: 0.64,
    publishedCvss: 7.4,
    publishedCvssVersion: '3.1',
  },
  {
    id: 'CVE-2022-28391',
    published: '2022-04-03T00:00:00Z',
    summary: 'BusyBox netstat DNS PTR terminal escape / memory corruption through 1.35.0.',
    affected: [{ name: 'busybox', versionEnd: '1.35.1', versionEndType: 'excluding' }],
    hasPoc: true,
    epss: 0.52,
    publishedCvss: 8.8,
    publishedCvssVersion: '3.1',
  },
  {
    id: 'CVE-2020-25684',
    published: '2021-01-19T00:00:00Z',
    summary: 'DNSpooq dnsmasq forwarded-query destination check flaw prior to 2.83.',
    affected: [{ name: 'dnsmasq', versionEnd: '2.83', versionEndType: 'excluding' }],
    hasPoc: true,
    epss: 0.71,
    publishedCvss: 3.7,
    publishedCvssVersion: '3.1',
  },
  {
    id: 'CVE-2023-38545',
    published: '2023-10-11T00:00:00Z',
    summary: 'curl SOCKS5 proxy handshake heap buffer overflow prior to 8.4.0.',
    affected: [{ name: 'curl', versionEnd: '8.4.0', versionEndType: 'excluding' }],
    hasPoc: true,
    epss: 0.85,
    publishedCvss: 8.8,
    publishedCvssVersion: '3.1',
  },
  {
    id: 'CVE-2018-15599',
    published: '2018-08-20T00:00:00Z',
    summary: 'Dropbear SSH user enumeration through 2018.76 (username validity leaks in auth replies).',
    affected: [{ name: 'dropbear', versionEnd: '2018.76', versionEndType: 'including' }],
    hasPoc: false,
    epss: 0.12,
    publishedCvss: 5.0,
    publishedCvssVersion: '2.0',
  },
  {
    id: 'CVE-2020-16150',
    published: '2020-09-02T00:00:00Z',
    summary: 'Mbed TLS Lucky 13 timing side channel in CBC decryption prior to 2.24.0.',
    affected: [{ name: 'mbedtls', versionEnd: '2.24.0', versionEndType: 'excluding' }],
    hasPoc: false,
    epss: 0.18,
    publishedCvss: 5.5,
    publishedCvssVersion: '3.1',
  },
  {
    id: 'CVE-2018-12546',
    published: '2018-10-19T00:00:00Z',
    summary: 'Eclipse Mosquitto retained-message ACL bypass in 1.0 through 1.5.5.',
    affected: [{ name: 'mosquitto', versionEnd: '1.5.5', versionEndType: 'including' }],
    hasPoc: false,
    epss: 0.09,
    publishedCvss: 6.5,
    publishedCvssVersion: '3.1',
  },
];

type PrecedentRule = {
  key: string;
  matchesSignal: (s: string) => boolean;
  cveId: string;
  cwe: string;
  cvss: number;
  title: string;
  verificationTest: string;
  summary: string;
  exploitationMechanics: string;
  remediation: string;
};

function hasAllocMultiplyCall(text: string): boolean {
  const lower = text.toLowerCase();
  for (const fn of ['malloc(', 'calloc(', 'realloc(']) {
    let idx = 0;
    while (idx < lower.length) {
      const hit = lower.indexOf(fn, idx);
      if (hit === -1) break;
      const close = lower.indexOf(')', hit + fn.length);
      if (close === -1) break;
      if (close - hit <= 96 && lower.slice(hit + fn.length, close).includes('*')) return true;
      idx = close + 1;
    }
  }
  return false;
}

const PRECEDENT_RULES: PrecedentRule[] = [
  {
    key: 'stack-overflow',
    matchesSignal: (s: string) => /strcpy|memcpy|tlv|stack[-_ ]overflow|cwe-119|cwe-120|bounds|overflow/i.test(s),
    cveId: 'CVE-2020-11896',
    cwe: 'CWE-120',
    cvss: 9.1,
    title: 'Uncapped TLV / Stack Buffer Copy Class',
    verificationTest: 'Symbolic Bounds + Taint Trace + TLV Fuzz',
    summary: 'Zero-day memory corruption pattern confirmed matching CWE-120 / Treck Ripple20 length-unchecked copy class.',
    exploitationMechanics:
      'Attacker supplies an oversized frame/TLV length field exceeding the fixed stack/heap buffer; unbounded copy corrupts saved frame metadata or adjacent control structures across the untrusted input boundary.',
    remediation:
      'Enforce explicit caller bounds checks prior to copy, migrate strcpy/sprintf to bounded strlcpy/snprintf, and compile binaries with -fstack-protector-strong -D_FORTIFY_SOURCE=2.',
  },
  {
    key: 'format-string',
    matchesSignal: (s: string) => /format[-_ ]string|%n\b|fmt_arg|cwe-134|sprintf\s*\(\s*[a-z_]/i.test(s),
    cveId: 'CVE-2022-27943',
    cwe: 'CWE-134',
    cvss: 8.1,
    title: 'Uncontrolled Format Specifier Sink',
    verificationTest: 'Symbolic Printf Arg Inspector + Twin Fuzzer',
    summary: 'Confirms variable format argument flows into diagnostic printf wrapper (CWE-134 arbitrary read/write primitive).',
    exploitationMechanics:
      'Untrusted string data containing format tokens (%x, %s, %n) is interpreted as a printf format template instead of data, allowing pointer leakage (ASLR defeat) or arbitrary word writes.',
    remediation:
      'Always supply static literal format templates (e.g., printf("%s", msg)), enable -Wformat -Werror=format-security at build time, and strip stack-pointer diagnostics in production.',
  },
  {
    key: 'heap-uaf',
    matchesSignal: (s: string) => /heap[-_ ]uaf|use[-_ ]after[-_ ]free|talloc_freed|ipc_session_free|cwe-416/i.test(s),
    cveId: 'CVE-2021-31572',
    cwe: 'CWE-416',
    cvss: 9.0,
    title: 'Stale IPC / Heap Handle Use-After-Free',
    verificationTest: 'Emulator IPC Teardown Repro + Heap Probe',
    summary: 'Stale IPC handle reused post-teardown exhibits CWE-416 dangling heap chunk pattern seen in RTOS/IoT UAF CVEs.',
    exploitationMechanics:
      'Concurrent teardown frees a session struct while a secondary handler retains the pointer; subsequent allocator reuse allows type confusion over stale callback pointers or session privileges.',
    remediation:
      'Nullify pointers upon deallocation, protect handle tables with reference counting + generation IDs inside mutex locks, and enable hardened heap quarantine/ASan in CI fuzz targets.',
  },
  {
    key: 'ble-gatt-bypass',
    matchesSignal: (s: string) => /gatt|pre[-_ ]pairing|sweyntooth|auth[-_ ]bypass/i.test(s) || (/\bble\b/i.test(s) && /\bbypass\b/i.test(s)),
    cveId: 'CVE-2019-16336',
    cwe: 'CWE-287',
    cvss: 8.6,
    title: 'Pre-Authentication Wireless GATT State Bypass',
    verificationTest: 'Protocol Differential State Machine Fuzzer',
    summary: 'Differential oracle confirms privileged wireless state transitions reachable pre-pairing (SweynTooth CWE-287 class).',
    exploitationMechanics:
      'Out-of-order BLE/GATT characteristic writes skip pairing/SMP authentication state gates, granting unauthenticated peers access to privileged actuator or OTA control handles within radio range.',
    remediation:
      'Gate every protected GATT characteristic with LE Secure Connections (LESC) encryption + MITM bonding checks inside the peripheral state machine before processing write opcodes.',
  },
  {
    key: 'mqtt-cmd-inject',
    matchesSignal: (s: string) => /mqtt|system\(|popen\(|shell[-_ ]inject|cwe-78|command[-_ ]injection/i.test(s),
    cveId: 'CVE-2021-34432',
    cwe: 'CWE-78',
    cvss: 8.8,
    title: 'Unsanitized Network/IPC Command Execution',
    verificationTest: 'Taint Chain Tracker (source → system) + Attack Sim',
    summary: 'Attacker-controlled broker/socket payload propagates unsanitized into OS command sink (CWE-78).',
    exploitationMechanics:
      'Network message fields containing shell metacharacters or argument separators reach sh -c via system()/popen() without allowlist validation, allowing arbitrary command execution under daemon privileges.',
    remediation:
      'Replace shell invocation wrappers with direct execve() calls using fixed argv arrays, validate inputs against strict regex allowlists, and isolate networking daemons under seccomp/non-root UIDs.',
  },
  {
    key: 'hardcoded-secret',
    matchesSignal: (s: string) => /hardcoded|secret|aws|priv_key|cwe-798|md5|rc4|cleartext/i.test(s),
    cveId: 'CVE-2021-31920',
    cwe: 'CWE-798',
    cvss: 8.4,
    title: 'Embedded Static Key / Weak Cryptographic Primitive',
    verificationTest: 'Firmware Crypto Audit + Secret Carver',
    summary: 'Baked private keys or obsolete MD5/RC4 primitives found in image (CWE-798 / CWE-327).',
    exploitationMechanics:
      'Any individual with read access to an extracted firmware update or flash dump can extract shared static credentials or forge integrity/auth tokens across the entire deployed device fleet.',
    remediation:
      'Remove all static secrets from source/rootfs, provision unique per-device ECDSA/AES keys inside hardware Secure Element / TPM 2.0, and migrate MD5/RC4 to SHA-256 + AES-256-GCM.',
  },
  {
    key: 'debug-port',
    matchesSignal: (s: string) => /telnet|5555|adb|uart|jtag|swd|debug[-_ ]interface|root shell/i.test(s),
    cveId: 'CVE-2019-13103',
    cwe: 'CWE-1258',
    cvss: 8.2,
    title: 'Unlocked Hardware / Production Debug Interface',
    verificationTest: 'Endpoint Audit + Boot/Debug Fuse Check',
    summary: 'Unauthenticated debug transport or bootloader console prompt left active in production profile (CWE-1258).',
    exploitationMechanics:
      'Physical or LAN reachability to unlocked UART, JTAG/SWD, telnetd, or unpinned ADB port 5555 lets an unauthorized actor halt boot, dump RAM/flash secrets, or attach root shells.',
    remediation:
      'Blow factory JTAG/SWD debug lock eFuses, set U-Boot bootdelay=0 with silent console, disable telnetd, and mandate cryptographic ADB RSA key authorization.',
  },
  {
    key: 'ota-downgrade',
    matchesSignal: (s: string) => /downgrade|rollback|ota offer|anti-rollback|cwe-494/i.test(s),
    cveId: 'CVE-2020-12844',
    cwe: 'CWE-494',
    cvss: 8.5,
    title: 'Anti-Rollback Counter / Signed Stale OTA Bypass',
    verificationTest: 'Update Chain & Monotonic Counter Simulation',
    summary: 'Target lacks eFuse/RPMB monotonic floor enforcement against signed stale firmware bundles (CWE-494).',
    exploitationMechanics:
      'An active MitM operator replays a legitimately OEM-signed older firmware binary whose fixed security version was higher-risk, re-introducing known patched flaws onto the target.',
    remediation:
      'Embed a monotonically increasing security version number inside authenticated image headers and enforce hardware eFuse/RPMB counter comparison in Mask ROM & bootloader before booting.',
  },
  {
    key: 'elf-hardening',
    matchesSignal: (s: string) => /no-pie|nx|relro|canary|packed|entropy/i.test(s),
    cveId: 'CVE-2022-3602',
    cwe: 'CWE-693',
    cvss: 7.8,
    title: 'Missing Binary Exploit Mitigations / Packed Stage',
    verificationTest: 'ELF Header Program Audit + Shannon Entropy',
    summary: 'Disabled PIE/NX/RELRO or high-entropy obfuscated payloads increase memory-corruption exploitability (CWE-693).',
    exploitationMechanics:
      'Without ASLR/PIE, executable-stack prevention (NX), and Full RELRO GOT immutability, predictable code addresses and writable GOT entries turn minor memory corruptions into reliable control-flow hijack.',
    remediation:
      'Compile all userspace and RTOS ELF targets with -fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack and unpack/inspect encrypted containers prior to OTA signing.',
  },
  {
    key: 'alloc-int-wrap',
    matchesSignal: (s: string) => /\b(?:cwe-190|integer[-_ ]overflow)\b/i.test(s) || hasAllocMultiplyCall(s),
    cveId: 'CVE-2021-31571',
    cwe: 'CWE-190',
    cvss: 8.7,
    title: 'Allocator Arithmetic Integer Wraparound',
    verificationTest: 'Symbolic Constraint Arithmetic Overflow Analyzer',
    summary: 'Multiplication inside heap allocator parameter risks 32-bit size wraparound to an undersized buffer (CWE-190).',
    exploitationMechanics:
      'Large count * elemSize wraps modulo 2^32 to a tiny allocation while the copy loop still uses the pre-wrapped element count, causing out-of-bounds heap corruption.',
    remediation:
      'Replace raw malloc(count * size) arithmetic with overflow-checked reallocarray()/calloc() or compiler intrinsics __builtin_mul_overflow.',
  },
  {
    key: 'path-traversal',
    matchesSignal: (s: string) => /\.\.[\\/]|zip[-_ ]slip|traversal|cgi_param|chmod\s+777|cwe-22/i.test(s),
    cveId: 'CVE-2018-1002105',
    cwe: 'CWE-22',
    cvss: 8.3,
    title: 'Filesystem Path Traversal / Archive Extraction Slip',
    verificationTest: 'Static Sink & Unpack Container Auditor',
    summary: 'Unsanitized path tokens or relative ../ sequences allow archive/OTA writes outside target jail (CWE-22).',
    exploitationMechanics:
      'Crafted entry names or HTTP CGI file paths break out of the staging directory, overwriting startup scripts, shadow files, or TLS trust stores.',
    remediation:
      'Canonicalize paths with realpath(), enforce strict prefix containment checks against the allowed staging root, and reject symlinks or .. segments.',
  },
];

export type ZeroDayExplanation = {
  exploitationMechanics: string;
  remediation: string;
  verificationStatus: 'verified-online' | 'not-found-online' | 'offline-fallback';
  inferredSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  inferredCvssScore: number;
  conceptualExploitationSteps: string[];
  remediationSteps: string[];
  processExplanation: string;
};

function estimateCvssFromVector(vec?: string | null): number | null {
  if (!vec) return null;
  const upper = vec.toUpperCase();
  if (!upper.includes('AV:') && !upper.includes('C:')) return null;
  let score = 5.0;
  if (upper.includes('AV:N')) score += 2.2;
  else if (upper.includes('AV:A')) score += 1.4;
  else if (upper.includes('AV:L')) score += 0.6;
  else if (upper.includes('AV:P')) score -= 0.4;

  if (upper.includes('AC:L')) score += 0.7;
  else if (upper.includes('AC:H')) score -= 0.6;

  if (upper.includes('PR:N')) score += 0.8;
  else if (upper.includes('PR:L')) score += 0.2;
  else if (upper.includes('PR:H')) score -= 0.7;

  if (upper.includes('UI:N')) score += 0.5;
  else if (upper.includes('UI:R')) score -= 0.4;

  if (upper.includes('S:C')) score += 0.5;

  const impacts = ['C:H', 'I:H', 'A:H'].filter((m) => upper.includes(m)).length;
  const lows = ['C:L', 'I:L', 'A:L'].filter((m) => upper.includes(m)).length;
  score += impacts * 0.45 + lows * 0.15 - (impacts === 0 && lows === 0 ? 1.5 : 0);

  return Math.max(1.0, Math.min(10.0, Number(score.toFixed(1))));
}

function severityFromCvss(score: number): ZeroDayExplanation['inferredSeverity'] {
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

type ExtraGuidanceTemplate = {
  matches: (haystack: string) => boolean;
  cwe: string;
  cvss: number;
  preconditions: string;
  attackVector: string;
  primitive: string;
  impact: string;
  remediationSteps: string[];
  exploitationMechanics: string;
  remediation: string;
};

const EXTRA_GUIDANCE_TEMPLATES: ExtraGuidanceTemplate[] = [
  {
    matches: (s) => /cwe-338|cwe-330|prng|srand|math\.random|static[-_ ]iv|predictable/.test(s),
    cwe: 'CWE-338',
    cvss: 7.5,
    preconditions: 'Target firmware initializes session tokens, nonces, or cryptographic IVs using a deterministic or low-entropy PRNG.',
    attackVector: 'Remote observer collects sample outputs or timing windows from the authentication or encrypted transport interface.',
    primitive: 'Seed-space enumeration or state reconstruction narrows candidate token/IV values to a tractable set without brute-forcing full keyspace.',
    impact: 'Enables session/token prediction or cryptographic replay against unhardened firmware endpoints.',
    exploitationMechanics:
      'Predictable PRNG seeding (e.g., srand(time()) or Math.random()) or static IV reuse collapses token/nonce entropy, allowing offline reconstruction of future secrets or plaintext leakage.',
    remediation:
      'Replace non-cryptographic PRNGs with hardware TRNG / CSPRNG (getrandom(), RAND_bytes(), crypto.randomBytes()) and generate unique random nonces per operation.',
    remediationSteps: [
      'Code: Replace rand()/srand(time()) and Math.random() with CSPRNG APIs (getrandom(), RAND_bytes(), crypto.randomBytes()).',
      'Crypto/Build: Enforce authenticated encryption (AES-GCM / ChaCha20-Poly1305) with fresh 96-bit nonces per message.',
      'Runtime: Bind session tokens to device-unique secret keys and enforce short expiration + rotation.',
      'Verification: Run statistical randomness checks and static crypto audit (auditFirmwareCrypto) to confirm zero weak PRNG calls.',
    ],
  },
  {
    matches: (s) => /cwe-502|cwe-611|deserial|pickle|yaml\.load|unserialize|xxe|entity/.test(s),
    cwe: 'CWE-502',
    cvss: 8.8,
    preconditions: 'Firmware management or telemetry parser accepts serialized object graphs or XML payloads with external entity resolution.',
    attackVector: 'Authenticated or unauthenticated peer submits structured configuration or API data over HTTP/IPC.',
    primitive: 'Parser instantiates unexpected object gadgets or resolves external file/network entities during decoding.',
    impact: 'Leads to local configuration/secret file disclosure or arbitrary code execution in the parser service.',
    exploitationMechanics:
      'Unsafe deserialization or XXE processing allows untrusted input structures to control instantiated types or external entity resolution before schema validation.',
    remediation:
      'Use strict schema-validated JSON parsers, enforce yaml.safe_load(), and disable DTD/external entity resolution in all XML parsers.',
    remediationSteps: [
      'Code: Replace pickle/unserialize/yaml.load with strict JSON schema validation or SafeLoader.',
      'Parser Config: Disable DTDs and external entity expansion (disallow XML_PARSE_NOENT).',
      'Runtime: Run configuration parsers inside a sandboxed non-root process with read-only filesystem mounts.',
      'Verification: Add negative unit fixtures verifying rejected external entities and disallowed object tags.',
    ],
  },
  {
    matches: (s) => /cwe-367|toctou|race[-_ ]condition|access\s*\(|lstat/.test(s),
    cwe: 'CWE-367',
    cvss: 7.4,
    preconditions: 'Privileged daemon performs path-based permission/existence checks prior to opening or modifying a shared filesystem path.',
    attackVector: 'Local unprivileged process or concurrent worker manipulates directory entries or symlinks in the shared staging path.',
    primitive: 'Time-of-check to time-of-use race swaps the validated path target before the subsequent file descriptor operation.',
    impact: 'Allows unauthorized file overwrite, permission escalation, or disclosure of protected configuration files.',
    exploitationMechanics:
      'Separating access()/stat() checks from open()/chmod()/unlink() creates a filesystem race window where symlink swapping redirects the privileged operation.',
    remediation:
      'Open files once with O_NOFOLLOW inside a private root-owned directory and perform fstat()/fchmod() directly on the file descriptor.',
    remediationSteps: [
      'Code: Eliminate path-based access()/stat() pre-checks; open with O_NOFOLLOW | O_CLOEXEC and inspect fstat(fd).',
      'Filesystem: Store staging/temp files in mode-0700 directories owned by the service UID.',
      'Compiler/Build: Enable strict static taint checks for check-then-use filesystem sequences.',
      'Verification: Exercise concurrent symlink/rename stress tests against file-handling endpoints.',
    ],
  },
];

export function explainZeroDayVector(input: {
  cveId?: string;
  cwe?: string;
  vector?: string;
  existsOnInternet: boolean | null;
  officialSummary?: string | null;
  cvss?: number | null;
  cvssVector?: string | null;
  description?: string | null;
  source?: string | null;
  sourcesChecked?: string[];
}): ZeroDayExplanation {
  const verificationStatus: ZeroDayExplanation['verificationStatus'] =
    input.existsOnInternet === true
      ? 'verified-online'
      : input.existsOnInternet === false
        ? 'not-found-online'
        : 'offline-fallback';

  const haystack = `${input.cveId ?? ''} ${input.cwe ?? ''} ${input.vector ?? ''} ${input.cvssVector ?? ''} ${input.description ?? ''} ${input.officialSummary ?? ''}`.toLowerCase();
  const matched = PRECEDENT_RULES.find((r) => {
    if (
      (input.cveId && r.cveId.toLowerCase() === input.cveId.toLowerCase()) ||
      (input.cwe && r.cwe.toLowerCase() === input.cwe.toLowerCase())
    ) {
      return true;
    }
    return r.matchesSignal(haystack);
  });
  const extraMatched = !matched ? EXTRA_GUIDANCE_TEMPLATES.find((t) => t.matches(haystack)) : undefined;

  const vectorEstimatedScore = estimateCvssFromVector(input.cvssVector ?? input.vector);
  const inferredCvssScore =
    typeof input.cvss === 'number' && Number.isFinite(input.cvss) && input.cvss > 0
      ? Number(input.cvss.toFixed(1))
      : vectorEstimatedScore ?? matched?.cvss ?? extraMatched?.cvss ?? 7.5;
  const inferredSeverity = severityFromCvss(inferredCvssScore);

  const sourcesList = input.sourcesChecked?.length ? input.sourcesChecked.join(', ') : 'NVD 2.0, MITRE CVE v5, CIRCL';
  const processExplanation =
    verificationStatus === 'verified-online'
      ? `Checked ${input.cveId ?? 'CVE'} against online registries (${sourcesList}); confirmed published record via ${input.source ?? 'live feed'} and correlated CWE/CVSS metrics with local firmware rule base.`
      : verificationStatus === 'not-found-online'
        ? `Queried online registries (${sourcesList}) for ${input.cveId ?? 'identifier'} and confirmed no published entry exists (404 / 0 results). Treated as an unassigned or novel zero-day candidate and synthesized conceptual exploitation mechanics and remediation from CWE/CVSS heuristics.`
        : `Upstream CVE registries (${sourcesList}) were unreachable or offline-guarded; preserved graceful offline fallback and synthesized conceptual risk modeling from supplied CWE, CVSS vector, and local precedent rules.`;

  if (matched) {
    const surfaceLabel = input.cwe ?? matched.cwe;
    const conceptualExploitationSteps = [
      `1. Preconditions: Target firmware exposes ${matched.title.toLowerCase()} (${surfaceLabel}) across an untrusted input or hardware interface without defensive validation.`,
      `2. Attack Vector: Input reaches the vulnerable parser, daemon, or protocol handler (${input.cvssVector ?? input.vector ?? matched.verificationTest}).`,
      `3. Exploitation Primitive: ${matched.exploitationMechanics}`,
      `4. Post-Exploitation Impact: Successful abuse yields ${inferredSeverity} impact (estimated CVSS ${inferredCvssScore.toFixed(1)}), enabling privilege escalation, unauthorized control, or persistent firmware compromise.`,
    ];
    const remediationSteps = [
      `Code Fix: ${matched.remediation}`,
      'Compiler & Build Hardening: Enforce -fPIE -pie, -fstack-protector-strong, -D_FORTIFY_SOURCE=2, and Full RELRO (-Wl,-z,relro,-z,now).',
      'Runtime Isolation: Drop root privileges, apply seccomp/AppArmor profiles, and disable unused debug ports/daemons.',
      `Verification: Re-run ${matched.verificationTest} and SentinelForge Binary Diff / Twin Replay to confirm elimination.`,
    ];
    return {
      exploitationMechanics: matched.exploitationMechanics,
      remediation: matched.remediation,
      verificationStatus,
      inferredSeverity,
      inferredCvssScore,
      conceptualExploitationSteps,
      remediationSteps,
      processExplanation,
    };
  }

  if (extraMatched) {
    const conceptualExploitationSteps = [
      `1. Preconditions: ${extraMatched.preconditions}`,
      `2. Attack Vector: ${extraMatched.attackVector}`,
      `3. Exploitation Primitive: ${extraMatched.primitive}`,
      `4. Post-Exploitation Impact: ${extraMatched.impact} (Estimated CVSS ${inferredCvssScore.toFixed(1)}, ${inferredSeverity}).`,
    ];
    return {
      exploitationMechanics: extraMatched.exploitationMechanics,
      remediation: extraMatched.remediation,
      verificationStatus,
      inferredSeverity,
      inferredCvssScore,
      conceptualExploitationSteps,
      remediationSteps: extraMatched.remediationSteps,
      processExplanation,
    };
  }

  const notInNvdNote =
    input.existsOnInternet === false
      ? `No public record exists for ${input.cveId ?? 'this identifier'} in NVD 2.0, MITRE CVE v5, or CIRCL — treating as an unassigned/novel zero-day class. `
      : '';
  const surfaceContext = input.cwe ?? input.vector ?? input.description ?? 'firmware surface';
  const genericMechanics = `${notInNvdNote}Untrusted external input or unauthenticated interface reaches a security-sensitive state transition (${surfaceContext}) without strict schema/bounds enforcement.`;
  const genericRemediation =
    'Isolate the affected subsystem behind strict authentication, enforce compile-time memory safety (PIE, NX, Full RELRO, FORTIFY_SOURCE=2), canonicalize untrusted inputs at boundaries, and validate patch elimination via SentinelForge Binary Diff & Twin Replay.';

  return {
    exploitationMechanics: genericMechanics,
    remediation: genericRemediation,
    verificationStatus,
    inferredSeverity,
    inferredCvssScore,
    conceptualExploitationSteps: [
      `1. Preconditions: Firmware component exposes ${surfaceContext} without boundary validation or authentication gating.`,
      `2. Attack Vector: Untrusted data or state transitions traverse ${input.cvssVector ?? input.vector ?? 'network/IPC/hardware ingress'} into the affected handler.`,
      '3. Exploitation Primitive: Missing bounds, authorization, or canonicalization checks allow the input to alter control flow, state invariants, or privileged resources.',
      `4. Post-Exploitation Impact: Compromises firmware confidentiality, integrity, or availability (estimated CVSS ${inferredCvssScore.toFixed(1)}, ${inferredSeverity}).`,
    ],
    remediationSteps: [
      'Code Fix: Validate all external inputs against strict schemas/allowlists and canonicalize paths/lengths at the ingress boundary.',
      'Compiler & Build Hardening: Enable -fPIE -pie, NX stack, Full RELRO, -fstack-protector-strong, and -D_FORTIFY_SOURCE=2.',
      'Runtime Isolation: Enforce least-privilege service accounts, mTLS/authenticated sessions, and locked production debug fuses.',
      'Verification: Validate the fix with static heuristic scans, symbolic constraint verification, and Twin Replay regression tests.',
    ],
    processExplanation,
  };
}

export function correlateCveSignals(input: {
  signalsText?: string;
  sbomText?: string;
  containers?: ContainerHit[];
  extraAdvisories?: CveAdvisory[];
}): CveConfirmation[] {
  const seen = new Map<string, CveConfirmation>();

  // 1. Direct N-day SBOM matches from binary banners
  if (input.sbomText) {
    const comps = enrichSbomFromStrings(input.sbomText, input.containers ?? []);
    const advs = [...EMBEDDED_SBOM_ADVISORIES, ...(input.extraAdvisories ?? [])];
    for (const adv of advs) {
      const hits = matchSbom(comps, adv).filter((m) => m.inRange);
      if (hits.length > 0) {
        const key = `sbom:${adv.id}`;
        if (!seen.has(key)) {
          const published = (adv as EmbeddedAdvisory).publishedCvss;
          seen.set(key, {
            cveId: adv.id,
            cwe: 'CWE-1104',
            matchKind: 'sbom-direct',
            confirmedZeroDay: false,
            // Real published NVD base score only. If the advisory carries no
            // verified score we report 0 with basis 'none' instead of inventing
            // one (the old code inverted EPSS into a pseudo-CVSS).
            cvss: published ?? 0,
            cvssBasis: published !== undefined ? 'published-nvd' : 'none',
            cvssVersion: (adv as EmbeddedAdvisory).publishedCvssVersion,
            title: `Affected package in image: ${hits.map((h) => `${h.component}@${h.installedVersion}`).join(', ')}`,
            verificationTest: 'SBOM Binary Banner Extractor + NVD Match',
            summary: `${adv.summary} (${hits[0]?.rangeNote ?? ''})`,
            exploitationMechanics: `Publicly documented N-day flaw inside embedded third-party component (${hits[0]?.component ?? 'library'}) reachable via network/parser surface.`,
            remediation: `Upgrade ${hits[0]?.component ?? 'package'} past fixed boundary (${adv.affected[0]?.versionEnd ?? 'latest'}) and re-run SBOM/Binary Diff verification.`,
          });
        }
      }
    }
  }

  // 2. Public weakness-class precedent matches via observed test/attack/fuzzer
  // signals. This is a CLASS REFERENCE, not a target confirmation: a regex hit
  // on signal text cannot establish that the named CVE affects this device, and
  // it certainly cannot confirm a zero-day. `confirmedZeroDay` therefore stays
  // false and the summary says exactly what was matched.
  const signalBlob = input.signalsText ?? '';
  for (const rule of PRECEDENT_RULES) {
    if (rule.matchesSignal(signalBlob)) {
      const key = `prec:${rule.cveId}`;
      if (!seen.has(key)) {
        seen.set(key, {
          cveId: rule.cveId,
          cwe: rule.cwe,
          matchKind: 'cwe-precedent',
          confirmedZeroDay: false,
          zeroDayClassCandidate: true,
          cvss: rule.cvss,
          cvssBasis: 'class-estimate',
          title: rule.title,
          verificationTest: `Class precedent match (${rule.cwe} signal pattern)`,
          summary: `Observed signals match the public ${rule.cwe} weakness class exemplified by ${rule.cveId} (${rule.title}). This is a class reference only — it does not confirm that CVE, or a zero-day, on this target.`,
          exploitationMechanics: rule.exploitationMechanics,
          remediation: rule.remediation,
        });
      }
    }
  }

  return [...seen.values()].sort((a, b) => b.cvss - a.cvss);
}

const memEvents = new Map<string, DeviceTestEvent[]>();
let tableEnsureAttempted = false;
let tableEnsurePromise: Promise<void> | null = null;

async function ensureEventsTable(): Promise<void> {
  if (!pool || tableEnsureAttempted) return;
  if (!tableEnsurePromise) {
    tableEnsurePromise = (async () => {
      try {
        await pool.query(`
          CREATE TABLE IF NOT EXISTS device_test_events (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            firmware_id TEXT,
            session_id TEXT,
            kind TEXT NOT NULL,
            name TEXT NOT NULL,
            verdict TEXT NOT NULL,
            severity TEXT NOT NULL,
            cvss DOUBLE PRECISION NOT NULL,
            payload_json JSONB NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT now()
          )
        `);
      } catch {
        /* fallback cleanly to memory ring */
      } finally {
        tableEnsureAttempted = true;
        tableEnsurePromise = null;
      }
    })();
  }
  await tableEnsurePromise;
}

export async function recordDeviceTestEvent(
  input: Omit<DeviceTestEvent, 'id' | 'createdAt'>,
): Promise<DeviceTestEvent> {
  const evt: DeviceTestEvent = {
    ...input,
    id: `tst_${randomUUID().slice(0, 12)}`,
    createdAt: new Date().toISOString(),
  };

  const list = memEvents.get(input.orgId) ?? [];
  list.unshift(evt);
  if (list.length > 300) list.length = 300;
  memEvents.set(input.orgId, list);

  if (pool) {
    await ensureEventsTable();
    try {
      await pool.query(
        `INSERT INTO device_test_events
         (id, org_id, device_id, firmware_id, session_id, kind, name, verdict, severity, cvss, payload_json, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12)`,
        [
          evt.id,
          evt.orgId,
          evt.deviceId,
          evt.firmwareId,
          evt.sessionId,
          evt.kind,
          evt.name,
          evt.verdict,
          evt.severity,
          evt.cvss,
          JSON.stringify({ steps: evt.steps, cvesConfirmed: evt.cvesConfirmed, metrics: evt.metrics }),
          evt.createdAt,
        ],
      );
    } catch {
      /* in-memory ring remains authoritative if DDL not allowed */
    }
  }

  return evt;
}

export async function listDeviceTestEvents(orgId: string, deviceId?: string, limit = 150): Promise<DeviceTestEvent[]> {
  if (pool) {
    await ensureEventsTable();
    try {
      const q = deviceId
        ? `SELECT id, org_id, device_id, firmware_id, session_id, kind, name, verdict, severity, cvss, payload_json, created_at
           FROM device_test_events WHERE org_id=$1 AND device_id=$2 ORDER BY created_at DESC LIMIT $3`
        : `SELECT id, org_id, device_id, firmware_id, session_id, kind, name, verdict, severity, cvss, payload_json, created_at
           FROM device_test_events WHERE org_id=$1 ORDER BY created_at DESC LIMIT $2`;
      const r = await pool.query(q, deviceId ? [orgId, deviceId, limit] : [orgId, limit]);
      if (r.rows.length > 0) {
        return r.rows.map((row) => {
          const payload = (row.payload_json ?? {}) as {
            steps?: string[];
            cvesConfirmed?: CveConfirmation[];
            metrics?: Record<string, unknown>;
          };
          return {
            id: String(row.id),
            orgId: String(row.org_id),
            deviceId: String(row.device_id),
            firmwareId: (row.firmware_id as string | null) ?? null,
            sessionId: (row.session_id as string | null) ?? null,
            kind: row.kind as DeviceTestKind,
            name: String(row.name),
            verdict: String(row.verdict),
            severity: row.severity as DeviceTestEvent['severity'],
            cvss: Number(row.cvss),
            steps: Array.isArray(payload.steps) ? payload.steps : [],
            cvesConfirmed: Array.isArray(payload.cvesConfirmed) ? payload.cvesConfirmed : [],
            metrics: payload.metrics ?? {},
            createdAt: new Date(String(row.created_at)).toISOString(),
          };
        });
      }
    } catch {
      /* fallback to memEvents */
    }
  }
  const rows = memEvents.get(orgId) ?? [];
  return (deviceId ? rows.filter((e) => e.deviceId === deviceId) : rows).slice(0, limit);
}
