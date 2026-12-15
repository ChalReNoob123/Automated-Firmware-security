// Deterministic, zero-ReDoS static & heuristic zero-day risk detector.
// Operates on extracted firmware strings, configuration snippets, source code,
// and raw firmware bytes without spawning external tools or using backtracking regexes.

export type ZeroDayRiskFactor = {
  id: string;
  category:
    | 'memory-corruption'
    | 'command-injection'
    | 'deserialization-xxe'
    | 'race-toctou'
    | 'path-traversal'
    | 'crypto-prng'
    | 'auth-backdoor'
    | 'integer-safety';
  severity: 'critical' | 'high' | 'medium';
  cwe: string;
  title: string;
  evidence: string;
  lineNumber: number | null;
  heuristicScore: number; // 0..100
  exploitationConcept: string;
  remediation: string;
};

export type ProcessMetadata = {
  stage: string;
  algorithm: string;
  inputsAnalyzed: string[];
  checksExecuted: number;
  decisionRule: string;
};

export type ZeroDayHeuristicReport = {
  riskScore: number;
  factors: ZeroDayRiskFactor[];
  process: ProcessMetadata;
};

const MAX_SCAN_BYTES = 512 * 1024;
const MAX_LINES = 15_000;
const MAX_LINE_CHARS = 2048;
const MAX_FACTORS = 64;

function extractPrintableBinaryStrings(binary: Uint8Array): string {
  const limit = Math.min(binary.length, MAX_SCAN_BYTES);
  const strings: string[] = [];
  let current = '';
  for (let i = 0; i < limit; i++) {
    const b = binary[i];
    if ((b >= 0x20 && b <= 0x7e) || b === 0x09) {
      if (current.length < MAX_LINE_CHARS) {
        current += String.fromCharCode(b);
      }
    } else if (b === 0x0a || b === 0x0d || b === 0x00) {
      if (current.length >= 4) strings.push(current);
      current = '';
    } else {
      if (current.length >= 4) strings.push(current);
      current = '';
    }
    if (strings.length >= 4000) break;
  }
  if (current.length >= 4) strings.push(current);
  return strings.join('\n');
}

function snippet(line: string): string {
  const trimmed = line.trim();
  return trimmed.length > 140 ? `${trimmed.slice(0, 137)}...` : trimmed;
}

function isWordChar(ch: string | undefined): boolean {
  return !!ch && /[a-zA-Z0-9_]/.test(ch);
}

/** Extracts the argument slice inside `fn(...)` using balanced paren scan (O(n), zero ReDoS). */
function findCallArg(line: string, fnName: string): string | null {
  let from = 0;
  while (from < line.length) {
    const idx = line.indexOf(fnName, from);
    if (idx === -1) return null;
    from = idx + fnName.length;
    if (idx > 0 && isWordChar(line[idx - 1])) continue;
    let cursor = from;
    while (cursor < line.length && (line[cursor] === ' ' || line[cursor] === '\t')) cursor++;
    if (line[cursor] !== '(') continue;
    let depth = 1;
    let i = cursor + 1;
    while (i < line.length && depth > 0 && i - cursor < 512) {
      if (line[i] === '(') depth++;
      else if (line[i] === ')') depth--;
      i++;
    }
    if (depth === 0) {
      return line.slice(cursor + 1, i - 1).trim();
    }
    return line.slice(cursor + 1, Math.min(line.length, cursor + 256)).trim();
  }
  return null;
}

function isSafePureLiteral(arg: string): boolean {
  if (!arg) return true;
  const isSingleQuoted = arg.startsWith("'") && arg.endsWith("'") && arg.indexOf("'", 1) === arg.length - 1;
  const isDoubleQuoted = arg.startsWith('"') && arg.endsWith('"') && arg.indexOf('"', 1) === arg.length - 1;
  if (!isSingleQuoted && !isDoubleQuoted) return false;
  const inner = arg.slice(1, -1);
  // Safe literal contains no interpolation, shell expansion, or format specifiers
  return !inner.includes('${') && !inner.includes('$(') && !inner.includes('`') && !/%[a-zA-Z]/.test(inner) && !/\$[A-Za-z_]/.test(inner);
}

const CMD_SINKS = ['system', 'popen', 'execl', 'execlp', 'child_process.exec', 'eval'] as const;
const TOCTOU_CHECKS = /\b(?:access|lstat|stat|os\.path\.exists|file_exists)\s*\(/;
const TOCTOU_USES = /\b(?:fopen|open|unlink|chmod|rename)\s*\(/;
const UNSAFE_DESER_RE = /\b(?:pickle\.loads|pickle\.load|unserialize)\s*\(|XML_PARSE_NOENT|<!ENTITY\b/i;
const YAML_LOAD_RE = /\byaml\.load\s*\(/;
const SAFE_YAML_RE = /\b(?:SafeLoader|CSafeLoader)\b/;
const UNBOUNDED_ALLOC_RE = /\b(?:gets|strcpy|sprintf|vsprintf|alloca)\s*\(/;
const SCANF_UNBOUNDED_RE = /\b[fs]?scanf\s*\([^;\n]{0,160}%s/;
const MEM_COPY_CALL_RE = /\b(?:memcpy|memmove)\s*\(/;
const SIGNED_GUARD_RE = /(?:<\s*0|<=\s*0|>=\s*0|\bSIZE_MAX\b|\bmin\s*\()/i;
const PATH_CONTEXT_RE = /\b(?:tar|unzip|zip|extract|archive|upload|cgi|httpd|http|path|join|fopen|open|realpath|filepath|docroot)\b/i;
const PATH_CANON_RE = /\b(?:realpath|canonicalize|path\.resolve|abspath|normpath|startsWith)\b/i;
const AUTH_BACKDOOR_RULES: { id: string; re: RegExp; title: string; cwe: string }[] = [
  {
    id: 'auth-telnetd-shell',
    re: /\btelnetd\b[^\n]{0,64}-l\s+\/bin\/sh\b/i,
    title: 'Unauthenticated telnetd root shell entrypoint',
    cwe: 'CWE-1258',
  },
  {
    id: 'auth-mirai-cred',
    re: /\broot:xc3511\b/i,
    title: 'Known Mirai / embedded default root credential hash',
    cwe: 'CWE-798',
  },
  {
    id: 'auth-default-admin',
    re: /\badmin:admin\b/i,
    title: 'Hardcoded default administrator credential pair',
    cwe: 'CWE-798',
  },
  {
    id: 'auth-init-shell',
    re: /\binit=\/bin\/sh\b/i,
    title: 'Kernel boot argument spawns interactive root shell',
    cwe: 'CWE-1258',
  },
  {
    id: 'auth-permit-root',
    re: /\bPermitRootLogin\s+yes\b/i,
    title: 'SSH configuration permits direct root login',
    cwe: 'CWE-798',
  },
];
const PRNG_CONTEXT_RE = /\b(?:token|session|auth|secret|key|nonce|csrf|otp|salt|iv|password|pin|cookie)\b/i;
const STATIC_IV_RE = /\b(?:iv|aes_iv|cipher_iv)\b\s*(?:\[\s*\d*\s*\])?\s*=\s*(?:\{?\s*(?:0x00|"0{8,}|'0{8,}|new\s+Uint8Array\s*\(\s*16\s*\))|"[A-Za-z0-9+/=]{8,}")/i;

export function analyzeZeroDayHeuristics(input: { text: string; binary?: Uint8Array }): ZeroDayHeuristicReport {
  const binaryText = input.binary && input.binary.length > 0 ? extractPrintableBinaryStrings(input.binary) : '';
  const rawCombined = [input.text || '', binaryText].filter(Boolean).join('\n').slice(0, MAX_SCAN_BYTES);

  const inputsAnalyzed: string[] = [];
  if (input.text && input.text.trim().length > 0) inputsAnalyzed.push(`text(${input.text.length} chars)`);
  if (input.binary && input.binary.length > 0) inputsAnalyzed.push(`binary(${input.binary.length} bytes)`);
  if (inputsAnalyzed.length === 0) inputsAnalyzed.push('empty');

  const lines = rawCombined ? rawCombined.split(/\r?\n/, MAX_LINES) : [];
  const factors: ZeroDayRiskFactor[] = [];
  const seenKeys = new Set<string>();

  const pushFactor = (factor: ZeroDayRiskFactor) => {
    if (factors.length >= MAX_FACTORS) return;
    const key = `${factor.id}:${factor.lineNumber ?? 'bin'}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    factors.push(factor);
  };

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const line = rawLine.length > MAX_LINE_CHARS ? rawLine.slice(0, MAX_LINE_CHARS) : rawLine;
    if (!line.trim()) continue;
    const lineNum = i + 1;

    // 1. Command Injection (CWE-78)
    let cmdHit = false;
    for (const sink of CMD_SINKS) {
      const arg = findCallArg(line, sink);
      if (arg !== null && !isSafePureLiteral(arg)) {
        cmdHit = true;
        pushFactor({
          id: 'zd-cwe78-cmd-injection',
          category: 'command-injection',
          severity: 'critical',
          cwe: 'CWE-78',
          title: `Dynamic command execution via ${sink}()`,
          evidence: snippet(line),
          lineNumber: lineNum,
          heuristicScore: 90,
          exploitationConcept:
            'Untrusted input containing shell metacharacters or command separators reaches a shell/evaluator sink without fixed-argument separation, enabling arbitrary command execution in the service privilege context.',
          remediation:
            'Replace shell wrappers with direct execve()/spawn() using fixed argv arrays, disable shell interpretation, and enforce strict character allowlists at the ingress boundary.',
        });
        break;
      }
    }
    if (!cmdHit && /\bsh\s+-c\b/.test(line) && (/\$\{?|\$\(|`|\+|%s/.test(line) || !/sh\s+-c\s+['"][^$`%]+['"]/.test(line))) {
      pushFactor({
        id: 'zd-cwe78-sh-c',
        category: 'command-injection',
        severity: 'critical',
        cwe: 'CWE-78',
        title: 'Interpolated sh -c subshell invocation',
        evidence: snippet(line),
        lineNumber: lineNum,
        heuristicScore: 88,
        exploitationConcept:
          'Interpolated variables passed to sh -c allow injected shell syntax to break out of intended argument boundaries and execute unintended commands.',
        remediation:
          'Invoke target binaries directly without sh -c, passing validated positional arguments as discrete argv elements.',
      });
    }

    // 2. TOCTOU Race Condition (CWE-367)
    if (TOCTOU_CHECKS.test(line)) {
      const windowEnd = Math.min(lines.length - 1, i + 8);
      for (let j = i; j <= windowEnd; j++) {
        const targetLine = lines[j];
        if (j === i) {
          // Check same line only after the check call
          const checkMatch = line.match(TOCTOU_CHECKS);
          const rest = checkMatch?.index != null ? line.slice(checkMatch.index + checkMatch[0].length) : '';
          if (!TOCTOU_USES.test(rest)) continue;
        } else if (!TOCTOU_USES.test(targetLine)) {
          continue;
        }
        pushFactor({
          id: 'zd-cwe367-toctou',
          category: 'race-toctou',
          severity: 'high',
          cwe: 'CWE-367',
          title: 'Time-of-Check to Time-of-Use (TOCTOU) filesystem race',
          evidence: `${snippet(line)} -> ${snippet(targetLine)}`,
          lineNumber: lineNum,
          heuristicScore: 78,
          exploitationConcept:
            'A filesystem permission or existence check (access/stat/lstat) is separated from the subsequent file operation (open/fopen/unlink/chmod), allowing a local race window to swap symlinks or target files between check and use.',
          remediation:
            'Operate on opened file descriptors using open(..., O_NOFOLLOW) followed by fstat()/fchmod()/fchown() instead of path-based pre-checks.',
        });
        break;
      }
    }

    // 3. Unsafe Deserialization / XXE (CWE-502 / CWE-611)
    if (UNSAFE_DESER_RE.test(line) || (YAML_LOAD_RE.test(line) && !SAFE_YAML_RE.test(line))) {
      const isXxe = /XML_PARSE_NOENT|<!ENTITY/i.test(line);
      pushFactor({
        id: isXxe ? 'zd-cwe611-xxe' : 'zd-cwe502-deserialization',
        category: 'deserialization-xxe',
        severity: isXxe || /pickle\.load/i.test(line) ? 'critical' : 'high',
        cwe: isXxe ? 'CWE-611' : 'CWE-502',
        title: isXxe
          ? 'XML external entity expansion enabled (XXE)'
          : 'Unsafe object deserialization sink without safe loader',
        evidence: snippet(line),
        lineNumber: lineNum,
        heuristicScore: isXxe ? 86 : 84,
        exploitationConcept: isXxe
          ? 'XML parsing with external entity resolution enabled allows crafted XML documents to read local firmware files or trigger server-side requests.'
          : 'Deserializing untrusted byte streams or YAML documents without a restricted safe loader allows arbitrary type instantiation or code execution during object reconstruction.',
        remediation: isXxe
          ? 'Disable external entity and DTD processing (disallow XML_PARSE_NOENT and DOCTYPE declarations) in XML parsers.'
          : 'Replace unsafe deserializers with JSON/schema-validated formats or enforce yaml.safe_load() / SafeLoader.',
      });
    }

    // 4. Unbounded Stack / VLA Allocation (CWE-120 / CWE-770)
    if (UNBOUNDED_ALLOC_RE.test(line) || SCANF_UNBOUNDED_RE.test(line)) {
      const isAlloca = /\balloca\s*\(/.test(line);
      const isConstantAlloca = isAlloca && /^\s*\d+\s*$/.test(findCallArg(line, 'alloca') ?? '');
      if (!isConstantAlloca) {
        const isCriticalSink = /\b(?:gets|strcpy|sprintf|vsprintf)\s*\(/.test(line);
        pushFactor({
          id: isAlloca ? 'zd-cwe770-alloca' : 'zd-cwe120-unbounded-copy',
          category: 'memory-corruption',
          severity: isCriticalSink ? 'critical' : 'high',
          cwe: isAlloca ? 'CWE-770' : 'CWE-120',
          title: isAlloca
            ? 'Unbounded dynamic stack allocation via alloca()'
            : 'Unbounded buffer copy / input sink',
          evidence: snippet(line),
          lineNumber: lineNum,
          heuristicScore: isCriticalSink ? 92 : 80,
          exploitationConcept: isAlloca
            ? 'Variable-sized stack allocation via alloca() with untrusted size values can exhaust the stack guard page or shift stack frames into adjacent memory.'
            : 'Copying or formatting untrusted data without a destination capacity bound overflows fixed stack or heap buffers, corrupting adjacent variables or saved control data.',
          remediation:
            'Replace gets/strcpy/sprintf/alloca with bounded alternatives (fgets, strlcpy, snprintf) and validate allocation sizes against strict upper bounds before stack/heap allocation.',
        });
      }
    }

    // 5. Integer Signedness / Wraparound (CWE-190 / CWE-195)
    let intHit = false;
    for (const allocFn of ['malloc', 'calloc', 'realloc'] as const) {
      const arg = findCallArg(line, allocFn);
      if (arg && arg.includes('*')) {
        const windowStart = Math.max(0, i - 4);
        const context = lines.slice(windowStart, i + 1).join('\n');
        if (!/SIZE_MAX|__builtin_mul_overflow|calloc\s*\(\s*1\s*,/i.test(context)) {
          intHit = true;
          pushFactor({
            id: 'zd-cwe190-alloc-mul',
            category: 'integer-safety',
            severity: 'high',
            cwe: 'CWE-190',
            title: `Unchecked multiplication inside ${allocFn}() size calculation`,
            evidence: snippet(line),
            lineNumber: lineNum,
            heuristicScore: 83,
            exploitationConcept:
              'Multiplying attacker-influenced counts and element sizes inside an allocator argument can wrap modulo 2^32 or 2^64 to a small allocation while subsequent copies use the un-wrapped count.',
            remediation:
              'Use __builtin_mul_overflow / reallocarray() or validate count <= SIZE_MAX / elem_size before allocation.',
          });
          break;
        }
      }
    }
    if (!intHit && MEM_COPY_CALL_RE.test(line)) {
      const copyArg = findCallArg(line, 'memcpy') ?? findCallArg(line, 'memmove');
      const parts = copyArg ? copyArg.split(',') : [];
      const lenExpr = parts[2]?.trim() ?? '';
      if (lenExpr && /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(lenExpr)) {
        const winStart = Math.max(0, i - 8);
        const preceding = lines.slice(winStart, i + 1).join('\n');
        const hasSignedDecl = new RegExp(`\\b(?:int|short|ssize_t)\\s+${lenExpr}\\b`).test(preceding);
        if (hasSignedDecl && !SIGNED_GUARD_RE.test(preceding)) {
          pushFactor({
            id: 'zd-cwe195-signed-len',
            category: 'integer-safety',
            severity: 'high',
            cwe: 'CWE-195',
            title: `Signed integer length '${lenExpr}' passed to memory copy without sign/upper-bound guard`,
            evidence: snippet(line),
            lineNumber: lineNum,
            heuristicScore: 81,
            exploitationConcept:
              'A negative signed length passes naive upper-bound comparisons (len < max) and converts to a massive size_t value inside memcpy/memmove, causing an out-of-bounds copy.',
            remediation:
              'Use unsigned size_t for all buffer lengths and enforce both lower (len >= 0 when parsed from signed input) and upper bounds checks prior to memory copies.',
          });
        }
      }
    }

    // 6. Path Traversal / Zip-Slip (CWE-22)
    if (line.includes('../') || line.includes('..\\')) {
      const ctxStart = Math.max(0, i - 5);
      const ctxEnd = Math.min(lines.length - 1, i + 5);
      const ctxWindow = lines.slice(ctxStart, ctxEnd + 1).join('\n');
      if (PATH_CONTEXT_RE.test(ctxWindow) && !PATH_CANON_RE.test(ctxWindow)) {
        pushFactor({
          id: 'zd-cwe22-path-traversal',
          category: 'path-traversal',
          severity: 'high',
          cwe: 'CWE-22',
          title: 'Relative path traversal sequence without canonical containment check',
          evidence: snippet(line),
          lineNumber: lineNum,
          heuristicScore: 80,
          exploitationConcept:
            'Unvalidated parent-directory traversal segments (../ or ..\\) inside archive extraction or HTTP/CGI path joins can escape the staging directory and read or overwrite sensitive system files.',
          remediation:
            'Canonicalize resolved target paths with realpath() / path.resolve(), verify strict prefix containment inside the allowlisted root directory, and reject symlinks or .. segments.',
        });
      }
    }

    // 7. Default / Backdoor Credentials & Debug Shells (CWE-798 / CWE-1258)
    for (const rule of AUTH_BACKDOOR_RULES) {
      if (rule.re.test(line)) {
        pushFactor({
          id: `zd-${rule.id}`,
          category: 'auth-backdoor',
          severity: 'critical',
          cwe: rule.cwe,
          title: rule.title,
          evidence: snippet(line),
          lineNumber: lineNum,
          heuristicScore: 94,
          exploitationConcept:
            'Embedded default credentials or unauthenticated root debug shells expose administrative device access to any actor on the local network or physical debug bus.',
          remediation:
            'Remove default credentials and debug shell triggers from production builds, require unique per-device provisioning, and disable root remote login.',
        });
      }
    }

    // 8. Weak PRNG / Predictable Token (CWE-330 / CWE-338)
    if (/\bsrand\s*\(\s*(?:\(\s*unsigned(?:\s+int)?\s*\)\s*)?time\s*\(/.test(line)) {
      pushFactor({
        id: 'zd-cwe338-srand-time',
        category: 'crypto-prng',
        severity: 'medium',
        cwe: 'CWE-338',
        title: 'Time-seeded predictable PRNG (srand(time(...)))',
        evidence: snippet(line),
        lineNumber: lineNum,
        heuristicScore: 68,
        exploitationConcept:
          'Seeding rand() with second-resolution wall-clock time makes generated nonces, session IDs, or keys enumerable within a narrow timestamp window.',
        remediation:
          'Replace rand()/srand(time()) with a cryptographically secure RNG (getrandom(), /dev/urandom, RAND_bytes(), or crypto.randomBytes()).',
      });
    } else if (/Math\.random\s*\(\s*\)/.test(line)) {
      const win = lines.slice(Math.max(0, i - 2), Math.min(lines.length, i + 3)).join('\n');
      if (PRNG_CONTEXT_RE.test(win)) {
        pushFactor({
          id: 'zd-cwe338-math-random',
          category: 'crypto-prng',
          severity: 'high',
          cwe: 'CWE-338',
          title: 'Non-cryptographic Math.random() used in security/token context',
          evidence: snippet(line),
          lineNumber: lineNum,
          heuristicScore: 76,
          exploitationConcept:
            'Math.random() uses a non-cryptographic PRNG whose internal state can be inferred from observed outputs, enabling prediction of session tokens, nonces, or reset codes.',
          remediation:
            'Use Node crypto.randomBytes() / crypto.randomUUID() or Web Crypto crypto.getRandomValues() for all authentication, session, and cryptographic values.',
        });
      }
    } else if (STATIC_IV_RE.test(line)) {
      pushFactor({
        id: 'zd-cwe330-static-iv',
        category: 'crypto-prng',
        severity: 'high',
        cwe: 'CWE-330',
        title: 'Hardcoded or zero-initialized cryptographic IV',
        evidence: snippet(line),
        lineNumber: lineNum,
        heuristicScore: 75,
        exploitationConcept:
          'Reusing a static or all-zero initialization vector across ciphertexts leaks plaintext equality and compromises semantic security in CBC/CTR/GCM modes.',
        remediation:
          'Generate a fresh unpredictable IV/nonce from a CSPRNG for every encryption operation and authenticate it with AEAD (AES-GCM / ChaCha20-Poly1305).',
      });
    }
  }

  // Compute bounded aggregate riskScore (0..100)
  let riskScore = 0;
  if (factors.length > 0) {
    const maxScore = Math.max(...factors.map((f) => f.heuristicScore));
    const uniqueCats = new Set(factors.map((f) => f.category)).size;
    riskScore = Math.min(100, Math.round(maxScore * 0.72 + Math.min(28, uniqueCats * 7 + factors.length * 2)));
  }

  return {
    riskScore,
    factors,
    process: {
      stage: 'zero-day-heuristic',
      algorithm: '8-rule bounded line/token heuristic scanner (CWE-78/367/502/611/120/770/190/195/22/798/1258/330/338)',
      inputsAnalyzed,
      checksExecuted: 8,
      decisionRule:
        'Scans bounded text/binary strings with zero-ReDoS token scanners; scores max factor severity + category breadth into 0..100 riskScore.',
    },
  };
}
