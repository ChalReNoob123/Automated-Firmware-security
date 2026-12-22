import { createHash } from 'node:crypto';
import request from 'supertest';
import { describe, expect, it } from 'vitest';
import { app } from '../src/app.js';
import { signAccess } from '../src/auth.js';

function solveHashcash(seed: string, difficultyBits: number): string {
  for (let n = 0; n < 2_000_000; n++) {
    const nonce = String(n);
    const hex = createHash('sha256').update(`${seed}:${nonce}`).digest('hex');
    let rem = difficultyBits;
    let ok = true;
    for (let i = 0; i < hex.length && rem > 0; i++) {
      const nib = parseInt(hex[i], 16);
      if (rem >= 4) {
        if (nib !== 0) {
          ok = false;
          break;
        }
        rem -= 4;
      } else {
        if ((nib & (0xf << (4 - rem))) !== 0) ok = false;
        break;
      }
    }
    if (ok) return nonce;
  }
  throw new Error('Could not solve puzzle within bound');
}

describe('SentinelForge Defense Modules D1–D5', () => {
  const adminToken = () =>
    signAccess({ id: 'usr_admin_1', orgId: 'org_def_test', role: 'Admin' }).token;

  it('D1: commits blinded entries, verifies Merkle proofs & enforces smart-contract RBAC', async () => {
    const tok = await adminToken();

    const commitRes = await request(app)
      .post('/v1/defense/blockchain/commit')
      .set('Authorization', `Bearer ${tok}`)
      .send({ event: 'test.audit.event', severity: 'medium', metadata: { secretField: 'redacted-by-salt' } });
    expect(commitRes.status).toBe(201);
    const entryId = commitRes.body.entry.entryId as string;

    // Raw metadata value must NEVER appear in the blinded entry
    expect(JSON.stringify(commitRes.body.entry)).not.toContain('redacted-by-salt');

    const proofRes = await request(app)
      .get(`/v1/defense/blockchain/proof/${entryId}`)
      .set('Authorization', `Bearer ${tok}`);
    expect(proofRes.status).toBe(200);
    expect(proofRes.body.verified).toBe(true);

    const verifyRes = await request(app)
      .get('/v1/defense/blockchain/verify')
      .set('Authorization', `Bearer ${tok}`);
    expect(verifyRes.status).toBe(200);
    expect(verifyRes.body.valid).toBe(true);

    // Smart-contract policy check: scan:run requires attestation
    const denied = await request(app)
      .post('/v1/defense/blockchain/check-access')
      .set('Authorization', `Bearer ${tok}`)
      .send({ action: 'scan:run' });
    expect(denied.body.allowed).toBe(false);

    await request(app)
      .post('/v1/defense/blockchain/attest')
      .set('Authorization', `Bearer ${tok}`)
      .send({ attestationId: 'att-xyz-1' })
      .expect(200);

    const allowed = await request(app)
      .post('/v1/defense/blockchain/check-access')
      .set('Authorization', `Bearer ${tok}`)
      .send({ action: 'scan:run', attestationId: 'att-xyz-1' });
    expect(allowed.body.allowed).toBe(true);
  });

  it('D2: AI threat detection auto-isolates a compromised node, generates Markdown incident report, and restores it', async () => {
    const tok = await adminToken();
    const simRes = await request(app)
      .post('/v1/defense/incidents/simulate')
      .set('Authorization', `Bearer ${tok}`)
      .send({
        route: '/v1/firmware/upload',
        method: 'POST',
        probeTags: ['sqli-probe', 're-probe', 'consensus-tamper'],
        authFailureBurst: 10,
      });
    expect(simRes.status).toBe(200);
    expect(simRes.body.autoIsolated).toBe(true);
    expect(simRes.body.riskScore).toBeGreaterThanOrEqual(78);
    const incId = simRes.body.incident.id as string;
    const isolatedNodeId = simRes.body.incident.affectedNodeId as string;

    const mdRes = await request(app)
      .get(`/v1/defense/incidents/${incId}/markdown`)
      .set('Authorization', `Bearer ${tok}`);
    expect(mdRes.status).toBe(200);
    expect(mdRes.text).toContain(incId);
    expect(mdRes.text).toContain('Actionable Remediation Steps');

    // Restore LB node & validator cleanly
    await request(app)
      .post('/v1/defense/nodes/restore')
      .set('Authorization', `Bearer ${tok}`)
      .send({ nodeId: isolatedNodeId })
      .expect(200);
    await request(app)
      .post('/v1/defense/nodes/restore')
      .set('Authorization', `Bearer ${tok}`)
      .send({ nodeId: 'val-5' })
      .expect(200);
  });

  it('D3: protects JS artifact with string vaulting, AES-256-GCM envelope, Ed25519 seal, and unwraps cleanly', async () => {
    const tok = await adminToken();
    const protectRes = await request(app)
      .post('/v1/defense/anti-re/protect')
      .set('Authorization', `Bearer ${tok}`)
      .send({
        moduleName: 'proprietary_scoring.js',
        mode: 'js-obfuscation',
        content: 'const secret = "internal-heuristics-v9"; return secret + "ok-token";',
      });
    expect(protectRes.status).toBe(200);
    expect(protectRes.body.plaintextStringsVaulted).toBeGreaterThanOrEqual(2);
    expect(protectRes.body.protectedSourcePreview).not.toContain('internal-heuristics-v9');
    expect(protectRes.body.entropyAfter).toBeGreaterThan(3);

    const unwrapRes = await request(app)
      .post('/v1/defense/anti-re/verify')
      .set('Authorization', `Bearer ${tok}`)
      .send({
        moduleName: 'proprietary_scoring.js',
        keyId: protectRes.body.keyId,
        iv: protectRes.body.encryptedEnvelope.iv,
        authTag: protectRes.body.encryptedEnvelope.authTag,
        ciphertextB64: protectRes.body.encryptedEnvelope.ciphertextB64,
        tamperSeal: protectRes.body.tamperSeal,
      });
    expect(unwrapRes.status).toBe(200);
    expect(unwrapRes.body.valid).toBe(true);

    // Tampered seal must fail verification
    const badSeal = await request(app)
      .post('/v1/defense/anti-re/verify')
      .set('Authorization', `Bearer ${tok}`)
      .send({
        moduleName: 'proprietary_scoring.js',
        keyId: protectRes.body.keyId,
        iv: protectRes.body.encryptedEnvelope.iv,
        authTag: protectRes.body.encryptedEnvelope.authTag,
        ciphertextB64: protectRes.body.encryptedEnvelope.ciphertextB64,
        tamperSeal: protectRes.body.tamperSeal.slice(0, -4) + 'AAAA',
      });
    expect(badSeal.body.valid).toBe(false);

    // Key rotation mints a new version
    const rot = await request(app)
      .post('/v1/defense/anti-re/rotate')
      .set('Authorization', `Bearer ${tok}`)
      .expect(200);
    expect(rot.body.key.version).toBeGreaterThanOrEqual(2);
  });

  it('D4 & D5: monitors /v1/* endpoints, traps scanner User-Agent in endless stateless puzzle tarpit', async () => {
    const tok = await adminToken();

    // Lower difficulty temporarily for fast deterministic unit test
    await request(app)
      .post('/v1/defense/tarpit/config')
      .set('Authorization', `Bearer ${tok}`)
      .send({ enabled: true, difficultyBits: 8 })
      .expect(200);

    // Scanner UA hitting unauthenticated route gets caught in the endless labyrinth (429 challenge)
    const caught = await request(app)
      .get('/v1/modules')
      .set('User-Agent', 'sqlmap/1.8');
    expect(caught.status).toBe(429);
    expect(caught.body.loopMode).toBe('endless-labyrinth');
    expect(caught.body.depth).toBe(0);

    // Solving stage 0 always unlocks stage 1 (endless puzzle loop!)
    const nonce0 = solveHashcash(caught.body.seed, caught.body.difficultyBits);
    const step1 = await request(app)
      .post('/v1/defense/challenge/verify')
      .send({
        seed: caught.body.seed,
        depth: caught.body.depth,
        difficultyBits: caught.body.difficultyBits,
        cursorSig: caught.body.cursorSig,
        nonce: nonce0,
      });
    expect(step1.status).toBe(200);
    expect(step1.body.solvedDepth).toBe(0);
    expect(step1.body.nextChallenge.depth).toBe(1);
    expect(step1.body.nextChallenge.decoyControlFlow.length).toBe(3);

    // Endpoint monitor recorded real endpoints
    const ep = await request(app)
      .get('/v1/defense/endpoints')
      .set('Authorization', `Bearer ${tok}`);
    expect(ep.status).toBe(200);
    expect(ep.body.monitoredEndpointCount).toBeGreaterThan(0);

    // Clean up trapped clients
    await request(app)
      .post('/v1/defense/tarpit/release')
      .set('Authorization', `Bearer ${tok}`)
      .send({ clientHash: '*' })
      .expect(200);
  });
});
