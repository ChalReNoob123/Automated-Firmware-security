// Cryptographic posture, TLS, certificate & PRNG auditor for embedded firmware images.

export type CryptoSeverity = 'critical' | 'high' | 'medium' | 'low';

export type CryptoFinding = {
  id: string;
  category: 'cipher' | 'tls' | 'prng' | 'certificate' | 'hash';
  severity: CryptoSeverity;
  title: string;
  evidence: string;
  remediation: string;
};

export type CryptoAuditReport = {
  postureScore: number; // 0..100
  grade: 'A' | 'B' | 'C' | 'D' | 'F';
  findings: CryptoFinding[];
  recommendations: string[];
};

const CRYPTO_RULES: readonly {
  id: string;
  category: CryptoFinding['category'];
  severity: CryptoSeverity;
  re: RegExp;
  title: string;
  remediation: string;
}[] = [
  {
    id: 'tls-verify-disabled',
    category: 'tls',
    severity: 'critical',
    re: /\b(?:SSL_VERIFY_NONE|CURLOPT_SSL_VERIFYPEER\s*,?\s*0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)\b/i,
    title: 'TLS Peer Certificate Verification Disabled',
    remediation: 'Enable strict X.509 certificate verification (SSL_VERIFY_PEER) with pinned trusted root CAs.',
  },
  {
    id: 'legacy-tls-protocol',
    category: 'tls',
    severity: 'high',
    re: /\b(?:SSLv2_client_method|SSLv3_method|TLSv1_client_method|SSL_OP_NO_TLSv1_2|ProtocolVersion::SSL3)\b/i,
    title: 'Deprecated SSLv2/SSLv3/TLS 1.0 Protocol Enabled',
    remediation: 'Restrict negotiated TLS sessions to TLS 1.2 or TLS 1.3 with AEAD cipher suites.',
  },
  {
    id: 'ecb-block-cipher',
    category: 'cipher',
    severity: 'high',
    re: /\b(?:EVP_aes_(?:128|192|256)_ecb|AES\/ECB\/|DES-ECB|RC4|EVP_rc4|EVP_des_cbc)\b/i,
    title: 'Insecure Block Cipher / ECB Mode / Broken Stream Cipher',
    remediation: 'Replace ECB/DES/RC4 with AES-256-GCM or ChaCha20-Poly1305 authenticated encryption.',
  },
  {
    id: 'predictable-prng',
    category: 'prng',
    severity: 'high',
    re: /\b(?:srand\s*\(\s*(?:0|1|time\s*\(\s*(?:NULL|0)\s*\))\s*\)|mt_srand\s*\(\s*0\s*\)|rand\s*\(\s*\)\s*%)/i,
    title: 'Predictable Non-Cryptographic PRNG Used in Firmware',
    remediation: 'Seed session nonces and keys strictly from hardware TRNG / /dev/urandom / getrandom(2).',
  },
  {
    id: 'weak-cert-signature',
    category: 'certificate',
    severity: 'medium',
    re: /\b(?:md5WithRSAEncryption|sha1WithRSAEncryption)\b|\bRSA_generate_key\s*\(\s*(?:512|1024)\b/i,
    title: 'Weak Certificate Signature (MD5/SHA-1) or 1024-bit RSA Key',
    remediation: 'Provision ECDSA P-256 / Ed25519 or RSA >= 2048-bit SHA-256 device identity certificates.',
  },
  {
    id: 'static-crypto-iv',
    category: 'cipher',
    severity: 'high',
    re: /(?:iv|nonce)\s*[:=]\s*["']?(?:0{16,32}|0123456789abcdef|ffffffffffffffff)["']?/i,
    title: 'Hardcoded Static Cryptographic IV / Nonce',
    remediation: 'Generate a unique 96-bit CSPRNG nonce per encryption operation.',
  },
];

const SEVERITY_PENALTY: Record<CryptoSeverity, number> = {
  critical: 30,
  high: 20,
  medium: 10,
  low: 5,
};

/**
 * Audits extracted firmware strings and certificates for weak ciphers, TLS bypass,
 * predictable PRNGs, and static nonces/IVs.
 */
export function auditFirmwareCrypto(text: string): CryptoAuditReport {
  if (!text.trim()) {
    return { postureScore: 100, grade: 'A', findings: [], recommendations: [] };
  }

  const findings: CryptoFinding[] = [];
  for (const rule of CRYPTO_RULES) {
    const m = rule.re.exec(text);
    if (m) {
      findings.push({
        id: rule.id,
        category: rule.category,
        severity: rule.severity,
        title: rule.title,
        evidence: m[0].slice(0, 80),
        remediation: rule.remediation,
      });
    }
  }

  const totalPenalty = findings.reduce((sum, f) => sum + SEVERITY_PENALTY[f.severity], 0);
  const postureScore = Math.max(0, 100 - totalPenalty);
  const grade =
    postureScore >= 90 ? 'A' : postureScore >= 75 ? 'B' : postureScore >= 55 ? 'C' : postureScore >= 35 ? 'D' : 'F';

  return {
    postureScore,
    grade,
    findings,
    recommendations: findings.map((f) => `${f.id}: ${f.remediation}`),
  };
}
