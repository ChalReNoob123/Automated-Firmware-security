// Signed & encrypted firmware update verification protocol.
// Prevents fake patches, downgraded builds, and trojanized OTA payloads before
// deployment across network segments.
//
// Envelope support:
// - Raw payload + detached Ed25519 signature over canonical manifest JSON:
//   `${version}|${rollbackCounter}|${sha256}|${segment}`
// - Optional AES-256-GCM encrypted update envelope (`SFUPD1` || 12B iv || 16B tag || ciphertext)
//   so updates remain confidential in transit and tamper-evident at rest.
import { createCipheriv, createDecipheriv, createHash, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import { extractStrings } from './binary.js';
import { probeDebugInterfaces } from './rootOfTrust.js';
import { scanSecrets, scanSinks } from './static.js';

const MAGIC = Buffer.from('SFUPD1', 'latin1');
const IV_LEN = 12;
const TAG_LEN = 16;

export type UpdateManifest = {
  version: string;
  rollbackCounter: number;
  sha256: string;
  segment: string;
  signatureBase64: string;
  publicKeyPem: string;
  previousCounter?: number;
};

export type UpdateVerifyResult = {
  authentic: boolean;
  signatureValid: boolean;
  digestValid: boolean;
  antiRollbackOk: boolean;
  encryptedEnvelope: boolean;
  backdoorIndicators: string[];
  verdict: 'verified' | 'rejected-tampered' | 'rejected-downgrade' | 'rejected-backdoor';
  reasons: string[];
  sha256: string;
};

export function canonicalManifestBytes(m: Pick<UpdateManifest, 'version' | 'rollbackCounter' | 'sha256' | 'segment'>): Buffer {
  return Buffer.from(`${m.version}|${m.rollbackCounter}|${m.sha256.toLowerCase()}|${m.segment}`, 'utf8');
}

export function generateUpdateSigningKeys(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  return { publicKeyPem: publicKey, privateKeyPem: privateKey };
}

export function signUpdateManifest(
  payload: Uint8Array,
  meta: { version: string; rollbackCounter: number; segment: string; privateKeyPem: string }
): { sha256: string; signatureBase64: string } {
  const sha256 = createHash('sha256').update(payload).digest('hex');
  const msg = canonicalManifestBytes({ version: meta.version, rollbackCounter: meta.rollbackCounter, sha256, segment: meta.segment });
  const sig = sign(null, msg, meta.privateKeyPem);
  return { sha256, signatureBase64: sig.toString('base64') };
}

export function sealUpdateEnvelope(payload: Uint8Array, key32: Uint8Array): Uint8Array {
  if (key32.length !== 32) throw new Error('encryption key must be 32 bytes');
  const iv = randomBytes(IV_LEN);
  const cipher = createCipheriv('aes-256-gcm', key32, iv);
  const ct = Buffer.concat([cipher.update(Buffer.from(payload)), cipher.final()]);
  return Buffer.concat([MAGIC, iv, cipher.getAuthTag(), ct]);
}

export function openUpdateEnvelope(envelope: Uint8Array, key32: Uint8Array): { payload: Uint8Array; encryptedEnvelope: boolean } {
  const buf = Buffer.from(envelope.buffer, envelope.byteOffset, envelope.byteLength);
  const isSealed = buf.length >= MAGIC.length + IV_LEN + TAG_LEN && buf.subarray(0, MAGIC.length).equals(MAGIC);
  if (!isSealed) return { payload: new Uint8Array(buf), encryptedEnvelope: false };
  if (key32.length !== 32) throw new Error('decryption key must be 32 bytes');
  const iv = buf.subarray(MAGIC.length, MAGIC.length + IV_LEN);
  const tag = buf.subarray(MAGIC.length + IV_LEN, MAGIC.length + IV_LEN + TAG_LEN);
  const ct = buf.subarray(MAGIC.length + IV_LEN + TAG_LEN);
  const decipher = createDecipheriv('aes-256-gcm', key32, iv);
  decipher.setAuthTag(tag);
  return { payload: new Uint8Array(Buffer.concat([decipher.update(ct), decipher.final()])), encryptedEnvelope: true };
}

export function verifyUpdatePackage(input: {
  rawBytes: Uint8Array;
  manifest: UpdateManifest;
  decryptionKey32?: Uint8Array;
}): UpdateVerifyResult {
  const reasons: string[] = [];
  let payload = input.rawBytes;
  let encryptedEnvelope = false;

  const buf = Buffer.from(input.rawBytes.buffer, input.rawBytes.byteOffset, input.rawBytes.byteLength);
  const looksEncrypted = buf.length >= MAGIC.length + IV_LEN + TAG_LEN && buf.subarray(0, MAGIC.length).equals(MAGIC);
  if (looksEncrypted) {
    if (!input.decryptionKey32) {
      return {
        authentic: false,
        signatureValid: false,
        digestValid: false,
        antiRollbackOk: false,
        encryptedEnvelope: true,
        backdoorIndicators: [],
        verdict: 'rejected-tampered',
        reasons: ['encrypted update envelope requires decryptionKey32'],
        sha256: '',
      };
    }
    try {
      const opened = openUpdateEnvelope(input.rawBytes, input.decryptionKey32);
      payload = opened.payload;
      encryptedEnvelope = opened.encryptedEnvelope;
    } catch (e) {
      return {
        authentic: false,
        signatureValid: false,
        digestValid: false,
        antiRollbackOk: false,
        encryptedEnvelope: true,
        backdoorIndicators: [],
        verdict: 'rejected-tampered',
        reasons: ['encrypted update envelope authentication failed: ' + (e as Error).message],
        sha256: '',
      };
    }
  }

  const sha256 = createHash('sha256').update(payload).digest('hex');
  const digestValid = sha256.toLowerCase() === input.manifest.sha256.toLowerCase();
  if (!digestValid) reasons.push(`SHA-256 mismatch: computed ${sha256.slice(0, 12)}… != manifest ${input.manifest.sha256.slice(0, 12)}…`);

  let signatureValid = false;
  try {
    const msg = canonicalManifestBytes({
      version: input.manifest.version,
      rollbackCounter: input.manifest.rollbackCounter,
      sha256: input.manifest.sha256,
      segment: input.manifest.segment,
    });
    signatureValid = verify(null, msg, input.manifest.publicKeyPem, Buffer.from(input.manifest.signatureBase64, 'base64'));
  } catch {
    signatureValid = false;
  }
  if (!signatureValid) reasons.push('Ed25519 signature verification failed');

  const prev = input.manifest.previousCounter ?? 0;
  const antiRollbackOk = input.manifest.rollbackCounter > prev;
  if (!antiRollbackOk) reasons.push(`anti-rollback violation: counter ${input.manifest.rollbackCounter} <= active ${prev}`);

  const extracted = extractStrings(payload);
  const secrets = scanSecrets(extracted);
  const debugs = probeDebugInterfaces(extracted);
  const sinks = scanSinks(extracted).filter((s) => s.sink === 'system' || s.sink === 'gets' || s.sink === 'execve');
  const backdoorIndicators = [
    ...secrets.map((s) => `secret:${s.ruleId}@line-${s.line}`),
    ...debugs.map((d) => `debug:${d.id}@line-${d.line}`),
    ...sinks.map((s) => `high-risk-sink:${s.sink}(${s.count})`),
  ];
  if (backdoorIndicators.length) reasons.push(`malicious/backdoor indicators in update payload: ${backdoorIndicators.join(', ')}`);

  let verdict: UpdateVerifyResult['verdict'] = 'verified';
  if (!digestValid || !signatureValid) verdict = 'rejected-tampered';
  else if (!antiRollbackOk) verdict = 'rejected-downgrade';
  else if (backdoorIndicators.length > 0) verdict = 'rejected-backdoor';

  const authentic = verdict === 'verified';
  return {
    authentic,
    signatureValid,
    digestValid,
    antiRollbackOk,
    encryptedEnvelope,
    backdoorIndicators,
    verdict,
    reasons,
    sha256,
  };
}
