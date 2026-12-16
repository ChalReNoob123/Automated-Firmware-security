import { Router } from 'express';
import { z } from 'zod';
import { generateUpdateSigningKeys, signUpdateManifest, verifyPatch, verifyUpdatePackage } from '@sentinelforge/workers';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import { requireAttestation } from './devices.js';
import { audit } from '../db.js';

// Automated patch verification (spec): prove the vulnerable path is gone.
// Gated — comparing builds is analysis work, not public readout.
const router = Router();

const hexBytes = (hex: string): Uint8Array => {
  if (!/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0 || hex.length === 0 || hex.length > 32 * 1024 * 1024)
    throw new Error('hex: even-length hex string, non-empty, ≤16MB image');
  return new Uint8Array(Buffer.from(hex, 'hex'));
};

router.post('/verify', requireAuth, requirePerm('scan:run'), requireAttestation, (req, res) => {
  const p = z
    .object({
      oldHex: z.string().min(2),
      newHex: z.string().min(2),
      oldText: z.string().max(2_000_000).optional(),
      newText: z.string().max(2_000_000).optional(),
      vulnSink: z.string().max(64).optional(),
      oldVersion: z.string().max(64).optional(),
      newVersion: z.string().max(64).optional(),
    })
    .safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message });
  try {
    res.json(
      verifyPatch({
        oldRaw: hexBytes(p.data.oldHex),
        newRaw: hexBytes(p.data.newHex),
        ...(p.data.oldText ? { oldText: p.data.oldText } : {}),
        ...(p.data.newText ? { newText: p.data.newText } : {}),
        ...(p.data.vulnSink ? { vulnSink: p.data.vulnSink } : {}),
        ...(p.data.oldVersion ? { oldVersion: p.data.oldVersion } : {}),
        ...(p.data.newVersion ? { newVersion: p.data.newVersion } : {}),
      })
    );
  } catch (e) {
    res.status(400).json({ error: (e as Error).message });
  }
});

// POST /v1/patch/verify-package — verify Ed25519 signature, SHA-256 integrity,
// anti-rollback counter, optional AES-256-GCM envelope, and backdoor scan.
router.post('/verify-package', requireAuth, requirePerm('scan:run'), requireAttestation, async (req, res) => {
  const p = z
    .object({
      payloadHex: z.string().min(2),
      version: z.string().min(1).max(64),
      rollbackCounter: z.number().int().min(0),
      previousCounter: z.number().int().min(0).optional(),
      sha256: z.string().regex(/^[0-9a-fA-F]{64}$/),
      segment: z.string().min(1).max(64).default('default'),
      signatureBase64: z.string().min(8).max(512),
      publicKeyPem: z.string().min(32).max(4096),
      decryptionKeyHex: z.string().regex(/^[0-9a-fA-F]{64}$/).optional(),
    })
    .safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message ?? 'invalid package verification request' });
  try {
    const rawBytes = hexBytes(p.data.payloadHex);
    const key32 = p.data.decryptionKeyHex ? new Uint8Array(Buffer.from(p.data.decryptionKeyHex, 'hex')) : undefined;
    const result = verifyUpdatePackage({
      rawBytes,
      manifest: {
        version: p.data.version,
        rollbackCounter: p.data.rollbackCounter,
        previousCounter: p.data.previousCounter,
        sha256: p.data.sha256,
        segment: p.data.segment,
        signatureBase64: p.data.signatureBase64,
        publicKeyPem: p.data.publicKeyPem,
      },
      decryptionKey32: key32,
    });
    const u = (req as unknown as { user?: { sub?: string; org?: string } }).user;
    await audit(result.authentic ? 'update_package_verified' : `update_package_${result.verdict}`, {
      userId: u?.sub,
      orgId: u?.org,
      ip: req.ip,
    });
    res.json(result);
  } catch (e) {
    res.status(400).json({ error: (e as Error).message });
  }
});

// POST /v1/patch/keygen-sign — generate an ephemeral Ed25519 keypair or sign with
// a caller-supplied privateKeyPem for CI/OTA manifest signing workflows.
router.post('/sign-manifest', requireAuth, requirePerm('scan:run'), requireAttestation, (req, res) => {
  const p = z
    .object({
      payloadHex: z.string().min(2),
      version: z.string().min(1).max(64),
      rollbackCounter: z.number().int().min(0),
      segment: z.string().min(1).max(64).default('default'),
      privateKeyPem: z.string().optional(),
    })
    .safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: p.error.issues[0]?.message ?? 'invalid manifest request' });
  try {
    const rawBytes = hexBytes(p.data.payloadHex);
    const keys = p.data.privateKeyPem ? { publicKeyPem: undefined, privateKeyPem: p.data.privateKeyPem } : generateUpdateSigningKeys();
    const signed = signUpdateManifest(rawBytes, {
      version: p.data.version,
      rollbackCounter: p.data.rollbackCounter,
      segment: p.data.segment,
      privateKeyPem: keys.privateKeyPem,
    });
    res.json({
      ...signed,
      ...(keys.publicKeyPem ? { publicKeyPem: keys.publicKeyPem } : {}),
    });
  } catch (e) {
    res.status(400).json({ error: (e as Error).message });
  }
});

export default router;
