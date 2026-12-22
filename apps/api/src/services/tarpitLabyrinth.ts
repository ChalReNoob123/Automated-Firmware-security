// Stateless Defensive Puzzle Tarpit / Endless Labyrinth.
//
// Purpose: Stall automated reverse-engineers, scrapers, and exploit scanners
// inside an endless deterministic decoy state-machine & SHA-256 proof-of-work
// chain with ZERO server memory growth (HMAC-signed cursor) and O(1) CPU per
// request. Never traps authenticated legitimate operators or /health probes.
import { createHash, createHmac, randomBytes } from 'node:crypto';
import { appendLedgerEntry } from './blockchainLedger.js';

type TarpitState = {
  enabled: boolean;
  difficultyBits: number;
  totalChallengesIssued: number;
  totalStepsSolved: number;
  maxDepthReached: number;
  activeTrapCount: number;
};

const tarpitSecret = randomBytes(32);
const decoyBranches = [
  'auth_v4_decrypt_seed_table',
  'fw_kernel_shadow_offset_map',
  'enclave_ecc_curve_init_stub',
  'bootloader_hmac_nonce_pivot',
  'attestation_merkle_branch_rx',
  'spi_flash_aes_sbox_variant',
  'jtag_unlock_sequence_stage',
  'crypto_kdf_round_constant',
];

const trappedClients = new Map<string, { clientHash: string; reason: string; depth: number; lastSeen: string; trappedAt: string }>();

const state: TarpitState = {
  enabled: true,
  difficultyBits: 12,
  totalChallengesIssued: 0,
  totalStepsSolved: 0,
  maxDepthReached: 0,
  activeTrapCount: 0,
};

function signCursor(seed: string, depth: number, bits: number): string {
  return createHmac('sha256', tarpitSecret).update(`${seed}|${depth}|${bits}`).digest('base64url').slice(0, 22);
}

function hasLeadingZeroBits(hexDigest: string, bits: number): boolean {
  let remaining = bits;
  for (let i = 0; i < hexDigest.length && remaining > 0; i++) {
    const nibble = parseInt(hexDigest[i], 16);
    if (Number.isNaN(nibble)) return false;
    if (remaining >= 4) {
      if (nibble !== 0) return false;
      remaining -= 4;
    } else {
      const mask = 0xf << (4 - remaining);
      return (nibble & mask) === 0;
    }
  }
  return true;
}

function generateDecoyGraph(seed: string, depth: number) {
  const hash = createHash('sha256').update(`decoy:${seed}:${depth}`).digest('hex');
  const nodes = Array.from({ length: 3 }, (_, idx) => {
    const pick = parseInt(hash.slice(idx * 4, idx * 4 + 2), 16) % decoyBranches.length;
    return {
      nodeId: `0x${hash.slice(idx * 6, idx * 6 + 6)}`,
      symbol: `${decoyBranches[pick]}_${(depth + idx) % 97}`,
      nextOffset: `0x${hash.slice(12 + idx * 4, 16 + idx * 4)}`,
      opaqueCheck: `((s^0x${hash.slice(idx * 2, idx * 2 + 4)})&3)===${idx % 3}`,
    };
  });
  return nodes;
}

export function trapClient(clientHash: string, reason: string) {
  const now = new Date().toISOString();
  const prev = trappedClients.get(clientHash);
  if (prev) {
    prev.lastSeen = now;
    prev.reason = reason;
    return prev;
  }
  const entry = { clientHash, reason, depth: 0, lastSeen: now, trappedAt: now };
  trappedClients.set(clientHash, entry);
  if (trappedClients.size > 200) {
    const firstKey = trappedClients.keys().next().value;
    if (firstKey) trappedClients.delete(firstKey);
  }
  state.activeTrapCount = trappedClients.size;
  appendLedgerEntry({
    event: 'tarpit.client.trapped',
    actor: 'tarpit-labyrinth',
    severity: 'high',
    metadata: { clientPrefix: clientHash.slice(0, 12), reason },
  });
  return entry;
}

export function isClientTrapped(clientHash: string): boolean {
  return state.enabled && trappedClients.has(clientHash);
}

export function releaseClient(clientHash: string): boolean {
  const ok = trappedClients.delete(clientHash);
  state.activeTrapCount = trappedClients.size;
  return ok;
}

export function clearAllTrapped() {
  trappedClients.clear();
  state.activeTrapCount = 0;
}

export function configureTarpit(input: { enabled?: boolean; difficultyBits?: number }) {
  if (typeof input.enabled === 'boolean') state.enabled = input.enabled;
  if (typeof input.difficultyBits === 'number' && Number.isFinite(input.difficultyBits)) {
    state.difficultyBits = Math.max(8, Math.min(20, Math.trunc(input.difficultyBits)));
  }
  return getTarpitStatus();
}

export function issueChallenge(opts?: { clientHash?: string; depth?: number; prevSeed?: string }) {
  const depth = Math.max(0, Math.min(1_000_000, opts?.depth ?? 0));
  const seed = createHash('sha256')
    .update(opts?.prevSeed ? `${opts.prevSeed}:${depth}` : randomBytes(16).toString('hex'))
    .digest('hex')
    .slice(0, 24);
  const difficultyBits = state.difficultyBits;
  const cursorSig = signCursor(seed, depth, difficultyBits);
  state.totalChallengesIssued += 1;
  if (depth > state.maxDepthReached) state.maxDepthReached = depth;

  if (opts?.clientHash) {
    const c = trappedClients.get(opts.clientHash);
    if (c) {
      c.depth = Math.max(c.depth, depth);
      c.lastSeen = new Date().toISOString();
    }
  }

  return {
    status: 'challenge-required',
    loopMode: 'endless-labyrinth',
    depth,
    seed,
    difficultyBits,
    algorithm: 'SHA-256 leading-zero-bits proof-of-work',
    cursorSig,
    instruction: `Find nonce string such that sha256("${seed}:" + nonce) begins with ${difficultyBits} zero bits, then POST to /v1/defense/challenge/verify.`,
    decoyControlFlow: generateDecoyGraph(seed, depth),
  };
}

export function verifyAndAdvanceChallenge(input: {
  seed: string;
  depth: number;
  difficultyBits: number;
  cursorSig: string;
  nonce: string;
  clientHash?: string;
}) {
  const expectedSig = signCursor(input.seed, input.depth, input.difficultyBits);
  if (input.cursorSig !== expectedSig) {
    return { valid: false, reason: 'invalid-cursor-signature' };
  }
  const digest = createHash('sha256').update(`${input.seed}:${input.nonce}`).digest('hex');
  if (!hasLeadingZeroBits(digest, input.difficultyBits)) {
    return { valid: false, reason: 'insufficient-leading-zero-bits', digestPrefix: digest.slice(0, 8) };
  }
  state.totalStepsSolved += 1;
  // Always issue the NEXT puzzle step — endless labyrinth for unauthorized scanners!
  const next = issueChallenge({
    clientHash: input.clientHash,
    depth: input.depth + 1,
    prevSeed: input.seed,
  });
  return {
    valid: true,
    solvedDepth: input.depth,
    digestPrefix: digest.slice(0, 12),
    message: `Stage ${input.depth} verified. Next required stage unlocked.`,
    nextChallenge: next,
  };
}

export function getTarpitStatus() {
  return {
    ...state,
    activeTrapCount: trappedClients.size,
    trappedClients: [...trappedClients.values()].slice(0, 50),
    safetyNote: 'Stateless HMAC-signed cursor (O(1) server memory/CPU); authenticated legitimate operators and /health are exempt.',
  };
}
