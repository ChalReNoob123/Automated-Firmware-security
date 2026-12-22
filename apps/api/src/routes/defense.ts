import { Router, type Request } from 'express';
import { z } from 'zod';
import { requireAuth, requirePerm } from '../middleware/rbac.js';
import { getEndpointMonitorStatus } from '../middleware/endpointMonitor.js';
import {
  CONTRACT_ROLES,
  appendLedgerEntry,
  evaluateContractAccess,
  getBlockchainStatus,
  getMerkleInclusionProof,
  registerContractAttestation,
  setValidatorIsolation,
  updateContractPolicy,
  verifyLedgerChain,
} from '../services/blockchainLedger.js';
import {
  evaluateThreatSignal,
  getAiDefenseStatus,
  onThreatIncident,
  renderIncidentMarkdown,
  restoreIsolatedNode,
  type ThreatIncidentReport,
} from '../services/aiThreatDefense.js';
import {
  getAntiReverseEngStatus,
  protectArtifact,
  rotateMasterKey,
  verifyAndUnwrapArtifact,
} from '../services/antiReverseEng.js';
import {
  clearAllTrapped,
  configureTarpit,
  getTarpitStatus,
  issueChallenge,
  releaseClient,
  verifyAndAdvanceChallenge,
} from '../services/tarpitLabyrinth.js';

type Authed = { user: { sub: string; org: string; role: string; username?: string } };
const userOf = (req: Request) => (req as unknown as Authed).user;

const router = Router();

// Public safe summary (zero sensitive data — lets signed-out UI inspect architecture status)
router.get('/summary', (_req, res) => {
  const bc = getBlockchainStatus();
  const ai = getAiDefenseStatus();
  const are = getAntiReverseEngStatus();
  const ep = getEndpointMonitorStatus();
  const tp = getTarpitStatus();
  res.json({
    blockchain: {
      mode: bc.mode,
      quorumThreshold: bc.quorumThreshold,
      activeValidators: bc.activeValidators,
      totalValidators: bc.totalValidators,
      zeroDowntimeHealthy: bc.zeroDowntimeHealthy,
      chainHeight: bc.chainHeight,
      chainValid: bc.verification.valid,
      contracts: bc.contracts,
    },
    aiDefense: {
      autoIsolateThreshold: ai.autoIsolateThreshold,
      totalSignalsEvaluated: ai.totalSignalsEvaluated,
      totalAutoIsolations: ai.totalAutoIsolations,
      totalIncidents: ai.totalIncidents,
      activeIsolatedNodes: ai.isolatedNodes.length,
    },
    antiReverseEng: {
      activeKeyVersion: are.activeKeyVersion,
      artifactsProtected: are.artifactsProtected,
      techniqueCount: are.techniques.length,
    },
    endpointMonitor: {
      monitoredEndpointCount: ep.monitoredEndpointCount,
      totalRequests: ep.totals.requests,
      flaggedRequests: ep.totals.flagged,
    },
    tarpit: {
      enabled: tp.enabled,
      difficultyBits: tp.difficultyBits,
      activeTrapCount: tp.activeTrapCount,
      totalChallengesIssued: tp.totalChallengesIssued,
      totalStepsSolved: tp.totalStepsSolved,
    },
  });
});

// --- D5: Public Stateless Puzzle Tarpit Challenge ---
router.get('/challenge', (_req, res) => {
  res.json(issueChallenge({ depth: 0 }));
});

const verifyChallengeSchema = z.object({
  seed: z.string().min(8).max(64),
  depth: z.number().int().min(0).max(1_000_000),
  difficultyBits: z.number().int().min(8).max(20),
  cursorSig: z.string().min(8).max(64),
  nonce: z.string().min(1).max(128),
});

router.post('/challenge/verify', (req, res) => {
  const parsed = verifyChallengeSchema.safeParse(req.body ?? {});
  if (!parsed.success) {
    return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid challenge payload' });
  }
  const result = verifyAndAdvanceChallenge(parsed.data);
  if (!result.valid) {
    return res.status(400).json(result);
  }
  return res.json(result);
});

// --- D1: Blockchain Quorum Ledger & Smart Contracts ---
router.get('/blockchain', requireAuth, requirePerm('read:audit'), (_req, res) => {
  res.json(getBlockchainStatus());
});

router.get('/blockchain/verify', requireAuth, requirePerm('read:audit'), (_req, res) => {
  res.json(verifyLedgerChain());
});

router.get('/blockchain/proof/:entryId', requireAuth, requirePerm('read:audit'), (req, res) => {
  const out = getMerkleInclusionProof(String(req.params.entryId));
  if (!out.found) return res.status(404).json({ error: 'Ledger entry not found' });
  return res.json(out);
});

const contractCheckSchema = z.object({
  action: z.string().min(1).max(64),
  role: z.string().optional(),
  attestationId: z.string().max(128).optional(),
});

router.post('/blockchain/check-access', requireAuth, (req, res) => {
  const parsed = contractCheckSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid access check payload' });
  const u = userOf(req);
  const out = evaluateContractAccess({
    actorId: u.sub,
    role: parsed.data.role ?? u.role,
    action: parsed.data.action,
    orgId: u.org,
    attestationId: parsed.data.attestationId,
  });
  return res.json(out);
});

const policySchema = z.object({
  action: z.string().min(2).max(64),
  minRole: z.enum(CONTRACT_ROLES),
  requiresAttestation: z.boolean(),
  active: z.boolean(),
});

router.post('/blockchain/policy', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = policySchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid policy rule' });
  const u = userOf(req);
  const rule = updateContractPolicy({ ...parsed.data, actor: u.username ?? u.sub });
  return res.json({ rule, status: getBlockchainStatus() });
});

const attestSchema = z.object({
  attestationId: z.string().min(2).max(128),
});

router.post('/blockchain/attest', requireAuth, requirePerm('attest:sign'), (req, res) => {
  const parsed = attestSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid attestationId' });
  const u = userOf(req);
  const commitment = registerContractAttestation(u.org, parsed.data.attestationId, u.username ?? u.sub);
  return res.json({ commitment, ok: true });
});

const commitSchema = z.object({
  event: z.string().min(2).max(80),
  severity: z.enum(['info', 'low', 'medium', 'high', 'critical']).optional(),
  metadata: z.record(z.string(), z.unknown()).optional(),
});

router.post('/blockchain/commit', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = commitSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid ledger entry payload' });
  const u = userOf(req);
  const { entry, block } = appendLedgerEntry({
    event: parsed.data.event,
    orgId: u.org,
    actor: u.username ?? u.sub,
    severity: parsed.data.severity ?? 'info',
    metadata: parsed.data.metadata ?? {},
  });
  return res.status(201).json({ entry, blockHeight: block?.height ?? null, blockHash: block?.blockHash ?? null });
});

const validatorActionSchema = z.object({
  validatorId: z.string().min(2).max(32),
  isolated: z.boolean(),
  reason: z.string().max(160).optional(),
});

router.post('/blockchain/validator', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = validatorActionSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid validator request' });
  const u = userOf(req);
  const val = setValidatorIsolation(parsed.data.validatorId, parsed.data.isolated, parsed.data.reason, u.username ?? u.sub);
  if (!val) return res.status(404).json({ error: 'Validator not found' });
  return res.json({ validator: val, status: getBlockchainStatus() });
});

// --- D2: AI-Driven Threat Defense & Incident Reports ---
router.get('/incidents', requireAuth, requirePerm('read:audit'), (_req, res) => {
  res.json(getAiDefenseStatus());
});

router.get('/incidents/:id/markdown', requireAuth, requirePerm('read:audit'), (req, res) => {
  const id = String(req.params.id);
  const inc = getAiDefenseStatus().incidents.find((i) => i.id === id);
  if (!inc) return res.status(404).json({ error: 'Incident not found' });
  res.setHeader('Content-Type', 'text/markdown; charset=utf-8');
  return res.send(renderIncidentMarkdown(inc));
});

router.get('/incidents/live', requireAuth, requirePerm('read:audit'), (req, res) => {
  res.setHeader('Content-Type', 'text/event-stream');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Connection', 'keep-alive');
  res.flushHeaders?.();
  let closed = false;
  const write = (chunk: string) => {
    if (closed || res.writableEnded || res.destroyed) return;
    try {
      res.write(chunk);
    } catch {
      closed = true;
    }
  };
  write(`event: ready\ndata: ${JSON.stringify({ ok: true })}\n\n`);
  const off = onThreatIncident((inc: ThreatIncidentReport) => {
    write(`event: incident\ndata: ${JSON.stringify(inc)}\n\n`);
  });
  const ka = setInterval(() => write(': keepalive\n\n'), 20_000);
  req.on('close', () => {
    closed = true;
    clearInterval(ka);
    off();
  });
});

const simulateThreatSchema = z.object({
  route: z.string().min(1).max(96).default('/v1/firmware/upload'),
  method: z.string().min(3).max(10).default('POST'),
  probeTags: z.array(z.string().max(40)).max(8).default(['sqli-probe', 're-probe', 'consensus-tamper']),
  payloadSample: z.string().max(4000).optional(),
  authFailureBurst: z.number().int().min(0).max(50).default(8),
  nodeId: z.string().max(32).optional(),
});

router.post('/incidents/simulate', requireAuth, requirePerm('scan:run'), (req, res) => {
  const parsed = simulateThreatSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid simulation payload' });
  const u = userOf(req);
  const out = evaluateThreatSignal({
    source: 'manual-simulation',
    route: parsed.data.route,
    method: parsed.data.method,
    statusCode: 403,
    latencyMs: 12,
    clientHash: `sim_${u.sub.slice(0, 12)}`,
    nodeId: parsed.data.nodeId,
    probeTags: parsed.data.probeTags,
    payloadSample: parsed.data.payloadSample,
    authFailureBurst: parsed.data.authFailureBurst,
  });
  return res.json(out);
});

const restoreSchema = z.object({ nodeId: z.string().min(2).max(40) });
router.post('/nodes/restore', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = restoreSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid nodeId' });
  const u = userOf(req);
  const out = restoreIsolatedNode(parsed.data.nodeId, u.username ?? u.sub);
  if (!out.restored) return res.status(404).json({ error: 'Node not found' });
  return res.json(out);
});

// --- D4: Real-Time API Endpoint Monitor ---
router.get('/endpoints', requireAuth, requirePerm('read:audit'), (_req, res) => {
  res.json(getEndpointMonitorStatus());
});

// --- D3: Anti-Reverse-Engineering Protection & Key Vault ---
router.get('/anti-re', requireAuth, requirePerm('read:all'), (_req, res) => {
  res.json(getAntiReverseEngStatus());
});

const protectSchema = z.object({
  moduleName: z.string().min(2).max(64).regex(/^[a-zA-Z0-9._-]+$/),
  content: z.string().min(4).max(100_000),
  mode: z.enum(['js-obfuscation', 'binary-envelope']).default('js-obfuscation'),
  puzzleDifficultyBits: z.number().int().min(8).max(18).optional(),
});

router.post('/anti-re/protect', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = protectSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: parsed.error.issues[0]?.message ?? 'Invalid protection payload' });
  const u = userOf(req);
  const result = protectArtifact({ ...parsed.data, actor: u.username ?? u.sub });
  return res.json(result);
});

const unwrapSchema = z.object({
  moduleName: z.string().min(2).max(64),
  keyId: z.string().min(4).max(64),
  iv: z.string().min(8).max(64),
  authTag: z.string().min(8).max(64),
  ciphertextB64: z.string().min(4).max(200_000),
  tamperSeal: z.string().min(16).max(256),
});

router.post('/anti-re/verify', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = unwrapSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid envelope payload' });
  return res.json(verifyAndUnwrapArtifact(parsed.data));
});

router.post('/anti-re/rotate', requireAuth, requirePerm('write:all'), (req, res) => {
  const u = userOf(req);
  const key = rotateMasterKey(u.username ?? u.sub);
  return res.json({ key, status: getAntiReverseEngStatus() });
});

// --- D5: Tarpit Admin Controls ---
router.get('/tarpit', requireAuth, requirePerm('read:audit'), (_req, res) => {
  res.json(getTarpitStatus());
});

const tarpitConfigSchema = z.object({
  enabled: z.boolean().optional(),
  difficultyBits: z.number().int().min(8).max(20).optional(),
});

router.post('/tarpit/config', requireAuth, requirePerm('write:all'), (req, res) => {
  const parsed = tarpitConfigSchema.safeParse(req.body ?? {});
  if (!parsed.success) return res.status(400).json({ error: 'Invalid tarpit config' });
  return res.json(configureTarpit(parsed.data));
});

router.post('/tarpit/release', requireAuth, requirePerm('write:all'), (req, res) => {
  const hash = typeof req.body?.clientHash === 'string' ? req.body.clientHash : '';
  if (hash === '*') {
    clearAllTrapped();
    return res.json({ cleared: true, status: getTarpitStatus() });
  }
  const ok = releaseClient(hash);
  return res.json({ released: ok, status: getTarpitStatus() });
});

export default router;
