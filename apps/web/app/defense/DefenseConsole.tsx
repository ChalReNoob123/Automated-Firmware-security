'use client';
import { useCallback, useEffect, useState } from 'react';
import { Badge, Card, Empty, Stat, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import BlenderUiElement from '../components/BlenderUiElement';
import { apiFetch, getAccess } from '../lib/auth';

type DefenseSummary = {
  blockchain: {
    mode: string;
    quorumThreshold: number;
    activeValidators: number;
    totalValidators: number;
    zeroDowntimeHealthy: boolean;
    chainHeight: number;
    chainValid: boolean;
    contracts: { name: string; path: string; solidity: string }[];
  };
  aiDefense: {
    autoIsolateThreshold: number;
    totalSignalsEvaluated: number;
    totalAutoIsolations: number;
    totalIncidents: number;
    activeIsolatedNodes: number;
  };
  antiReverseEng: {
    activeKeyVersion: number;
    artifactsProtected: number;
    techniqueCount: number;
  };
  endpointMonitor: {
    monitoredEndpointCount: number;
    totalRequests: number;
    flaggedRequests: number;
  };
  tarpit: {
    enabled: boolean;
    difficultyBits: number;
    activeTrapCount: number;
    totalChallengesIssued: number;
    totalStepsSolved: number;
  };
};

type BlockchainStatus = {
  mode: string;
  quorumThreshold: number;
  activeValidators: number;
  totalValidators: number;
  zeroDowntimeHealthy: boolean;
  chainHeight: number;
  latestBlockHash: string | null;
  privacyModel: string;
  verification: { valid: boolean; blocksChecked: number; totalEntries: number; reason: string | null };
  validators: { id: string; label: string; status: 'active' | 'isolated'; publicKeyFingerprint: string; blocksSigned: number; isolatedReason: string | null }[];
  policies: { action: string; minRole: string; requiresAttestation: boolean; active: boolean }[];
  recentBlocks: { height: number; merkleRoot: string; blockHash: string; proposerId: string; signatureCount: number; quorumMet: boolean; entryCount: number; timestamp: string }[];
};

type IncidentItem = {
  id: string;
  createdAt: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  riskScore: number;
  status: 'open' | 'isolated' | 'resolved';
  title: string;
  summary: string;
  affectedRoute: string;
  affectedNodeId: string | null;
  isolatedTargets: { type: string; id: string }[];
  indicators: string[];
  scoreBreakdown: { probeWeight: number; authBurstWeight: number; statusWeight: number; mlRiskWeight: number };
  remediationSteps: { priority: string; action: string; rationale: string }[];
};

type AiStatus = {
  autoIsolateThreshold: number;
  totalSignalsEvaluated: number;
  totalAutoIsolations: number;
  totalIncidents: number;
  avgRiskScore: number;
  isolatedNodes: { nodeId: string; reason: string; incidentId: string; at: string }[];
  incidents: IncidentItem[];
};

type EndpointStatus = {
  monitoredEndpointCount: number;
  totals: { requests: number; status2xx: number; status4xx: number; status5xx: number; flagged: number };
  endpoints: { key: string; method: string; route: string; requests: number; status2xx: number; status4xx: number; status5xx: number; flagged: number; avgLatencyMs: number; p95LatencyMs: number }[];
  recentEvents: { at: string; method: string; route: string; statusCode: number; latencyMs: number; clientHash: string; probeTags: string[] }[];
};

type AntiReStatus = {
  activeKeyId: string;
  activeKeyVersion: number;
  artifactsProtected: number;
  signingKeyFingerprint: string;
  x25519KeyFingerprint: string;
  techniques: string[];
  keys: { keyId: string; version: number; algorithm: string; fingerprint: string; createdAt: string; status: string }[];
};

type ProtectOutput = {
  moduleName: string;
  keyId: string;
  entropyBefore: number;
  entropyAfter: number;
  plaintextStringsVaulted: number;
  tamperSeal: string;
  protectedSourcePreview?: string;
  puzzleGate?: { seed: string; targetBits: number; description: string };
};

type ChallengeData = {
  depth: number;
  seed: string;
  difficultyBits: number;
  cursorSig: string;
  instruction: string;
  decoyControlFlow: { nodeId: string; symbol: string; nextOffset: string; opaqueCheck: string }[];
};

const SAMPLE_PROPRIETARY_JS = `function verifyDeviceKey(rawToken) {
  const endpoint = "internal://enclave-verify-v4";
  const tag = "sentinel-attest-ok";
  return rawToken.startsWith(tag) && endpoint.length > 0;
}`;

async function sha256HexBrowser(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function hasZeroBits(hex: string, bits: number): boolean {
  let rem = bits;
  for (let i = 0; i < hex.length && rem > 0; i++) {
    const nib = parseInt(hex[i], 16);
    if (rem >= 4) {
      if (nib !== 0) return false;
      rem -= 4;
    } else {
      return (nib & (0xf << (4 - rem))) === 0;
    }
  }
  return true;
}

export default function DefenseConsole() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [summary, setSummary] = useState<DefenseSummary | null>(null);
  const [bc, setBc] = useState<BlockchainStatus | null>(null);
  const [ai, setAi] = useState<AiStatus | null>(null);
  const [ep, setEp] = useState<EndpointStatus | null>(null);
  const [are, setAre] = useState<AntiReStatus | null>(null);
  const [tarpit, setTarpit] = useState<{ enabled: boolean; difficultyBits: number; activeTrapCount: number; totalChallengesIssued: number; totalStepsSolved: number; trappedClients: { clientHash: string; reason: string; depth: number; lastSeen: string }[] } | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [err, setErr] = useState<string | null>(null);

  // Anti-RE interactive state
  const [modName, setModName] = useState('attest_engine.js');
  const [modSource, setModSource] = useState(SAMPLE_PROPRIETARY_JS);
  const [protectedOut, setProtectedOut] = useState<ProtectOutput | null>(null);

  // Contract check interactive state
  const [checkAction, setCheckAction] = useState('scan:run');
  const [checkAttId, setCheckAttId] = useState('');
  const [checkResult, setCheckResult] = useState<{ allowed: boolean; reason: string } | null>(null);

  // Interactive tarpit sandbox state (works even signed out!)
  const [challenge, setChallenge] = useState<ChallengeData | null>(null);
  const [solving, setSolving] = useState(false);
  const [solveLog, setSolveLog] = useState<string[]>([]);

  const loadAll = useCallback(async () => {
    try {
      const sr = await apiFetch('/v1/defense/summary', { cache: 'no-store' });
      if (sr.ok) setSummary((await sr.json()) as DefenseSummary);
    } catch {
      /* ignore */
    }

    const tok = await getAccess();
    if (!tok) {
      setSignedIn(false);
      return;
    }
    setSignedIn(true);
    try {
      const [rBc, rAi, rEp, rAre, rTp] = await Promise.all([
        apiFetch('/v1/defense/blockchain', { cache: 'no-store' }),
        apiFetch('/v1/defense/incidents', { cache: 'no-store' }),
        apiFetch('/v1/defense/endpoints', { cache: 'no-store' }),
        apiFetch('/v1/defense/anti-re', { cache: 'no-store' }),
        apiFetch('/v1/defense/tarpit', { cache: 'no-store' }),
      ]);
      if (rBc.ok) setBc((await rBc.json()) as BlockchainStatus);
      if (rAi.ok) setAi((await rAi.json()) as AiStatus);
      if (rEp.ok) setEp((await rEp.json()) as EndpointStatus);
      if (rAre.ok) setAre((await rAre.json()) as AntiReStatus);
      if (rTp.ok) setTarpit(await rTp.json());
    } catch {
      /* ignore */
    }
  }, []);

  useEffect(() => {
    void loadAll();
  }, [loadAll]);

  const flash = (msg: string) => {
    setErr(null);
    setNotice(msg);
  };

  const runSimulateThreat = async () => {
    const r = await apiFetch('/v1/defense/incidents/simulate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        route: '/v1/firmware/upload',
        method: 'POST',
        probeTags: ['sqli-probe', 're-probe', 'consensus-tamper'],
        authFailureBurst: 9,
      }),
    });
    if (!r.ok) {
      setErr('Sign in as Analyst or Admin to run AI threat simulation.');
      return;
    }
    const j = await r.json();
    flash(`Incident ${j.incident?.id ?? ''} generated (risk ${j.riskScore}/100, autoIsolated=${String(j.autoIsolated)}).`);
    void loadAll();
  };

  const restoreNode = async (nodeId: string) => {
    const r = await apiFetch('/v1/defense/nodes/restore', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nodeId }),
    });
    if (!r.ok) {
      setErr(`Failed to restore ${nodeId}.`);
      return;
    }
    flash(`Restored node ${nodeId} back into active pool.`);
    void loadAll();
  };

  const runProtect = async () => {
    const r = await apiFetch('/v1/defense/anti-re/protect', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ moduleName: modName, content: modSource, mode: 'js-obfuscation' }),
    });
    if (!r.ok) {
      setErr('Admin role required to run anti-RE protection pipeline.');
      return;
    }
    setProtectedOut((await r.json()) as ProtectOutput);
    flash(`Module ${modName} obfuscated, string-vaulted, AES-256-GCM encrypted & Ed25519 sealed.`);
    void loadAll();
  };

  const rotateKey = async () => {
    const r = await apiFetch('/v1/defense/anti-re/rotate', { method: 'POST' });
    if (!r.ok) {
      setErr('Admin role required to rotate master encryption key.');
      return;
    }
    const j = await r.json();
    flash(`Master key rotated to ${j.key?.keyId} (v${j.key?.version}).`);
    void loadAll();
  };

  const downloadIncidentMd = async (id: string) => {
    const tok = await getAccess();
    const r = await fetch(`/api/proxy/v1/defense/incidents/${encodeURIComponent(id)}/markdown`, {
      headers: tok ? { Authorization: `Bearer ${tok}` } : {},
    });
    if (!r.ok) return;
    const text = await r.text();
    const blob = new Blob([text], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${id}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const fetchChallenge = async () => {
    const r = await apiFetch('/v1/defense/challenge', { cache: 'no-store' });
    if (r.ok) {
      const c = (await r.json()) as ChallengeData;
      setChallenge(c);
      setSolveLog((prev) => [`Issued Stage ${c.depth} (${c.difficultyBits}-bit SHA-256 puzzle)`, ...prev].slice(0, 8));
    }
  };

  const stepSolveChallenge = async () => {
    if (!challenge || solving) return;
    setSolving(true);
    try {
      const t0 = performance.now();
      let found: string | null = null;
      for (let i = 0; i < 200_000; i++) {
        const digest = await sha256HexBrowser(`${challenge.seed}:${i}`);
        if (hasZeroBits(digest, Math.min(14, challenge.difficultyBits))) {
          found = String(i);
          break;
        }
      }
      if (!found) {
        setSolveLog((prev) => ['Puzzle bound reached — attacker stalled!', ...prev].slice(0, 8));
        return;
      }
      const elapsed = Math.round(performance.now() - t0);
      const r = await apiFetch('/v1/defense/challenge/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          seed: challenge.seed,
          depth: challenge.depth,
          difficultyBits: challenge.difficultyBits,
          cursorSig: challenge.cursorSig,
          nonce: found,
        }),
      });
      const j = await r.json();
      if (j.nextChallenge) {
        setChallenge(j.nextChallenge as ChallengeData);
        setSolveLog((prev) => [`Solved Stage ${j.solvedDepth} (nonce=${found}, ${elapsed}ms) → Endless loop unlocked Stage ${j.nextChallenge.depth}`, ...prev].slice(0, 8));
        void loadAll();
      } else {
        setSolveLog((prev) => [`Verify returned: ${j.reason ?? 'error'}`, ...prev].slice(0, 8));
      }
    } finally {
      setSolving(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ProcessBanner
        moduleTag="DECENTRALIZED DEFENSE · D1–D5"
        title="Quorum Blockchain, AI Auto-Isolation, Anti-RE Vault & Endless Tarpit"
        summary="Unifies a 5-validator Ed25519 blinded audit ledger & smart-contract RBAC VM, AI-driven threat isolation wired into loadBalancer.ts, HKDF/AES-256-GCM/X25519 code protection, live /v1/* endpoint monitoring, and a stateless SHA-256 puzzle labyrinth."
        engines={['Ed25519 Quorum', 'AI Isolator', 'AES-256-GCM Vault', 'Hashcash Tarpit']}
        inputsLabel="Live /v1/* API requests, smart-contract policies, proprietary JS/binary artifacts"
        outputsLabel="Merkle-verified blocks, auto-isolated nodes, INC-* reports & obfuscated envelopes"
        steps={[
          { label: 'Monitor All APIs', detail: 'Linear-time WAF signatures, status ratios, and salted IP fingerprints across every /v1/* route.' },
          { label: 'AI Score & Isolate', detail: 'Cross-correlate probes, auth bursts, and ML ensemble scores to isolate compromised nodes.' },
          { label: 'Anchor On-Chain', detail: 'Commit blinded SHA-256 entries into a 3-of-5 Ed25519 quorum ledger with Merkle proofs.' },
          { label: 'Obfuscate & Trap', detail: 'Protect proprietary code with HKDF/GCM/flattening and stall scanners in endless PoW loops.' },
        ]}
      />

      {notice && (
        <div role="status" className="sf-glass" style={{ borderRadius: 12, padding: '10px 14px', borderColor: 'rgba(52,211,153,0.4)', fontSize: 12.5, color: '#a7f3d0' }}>
          {notice}
        </div>
      )}
      {err && (
        <div role="alert" className="sf-glass" style={{ borderRadius: 12, padding: '10px 14px', borderColor: 'rgba(251,113,133,0.4)', fontSize: 12.5, color: '#fda4af' }}>
          {err}
        </div>
      )}

      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap' }}>
        <div style={{ flex: '1 1 170px', display: 'flex' }}>
          <Stat label="QUORUM LEDGER" value={summary ? `${summary.blockchain.activeValidators}/${summary.blockchain.totalValidators}` : '5/5'} sub={summary?.blockchain.chainValid ? `Height ${summary.blockchain.chainHeight} · valid` : 'Ed25519 PBFT'} />
        </div>
        <div style={{ flex: '1 1 170px', display: 'flex' }}>
          <Stat label="AUTO-ISOLATIONS" value={String(summary?.aiDefense.totalAutoIsolations ?? 0)} sub={`${summary?.aiDefense.activeIsolatedNodes ?? 0} currently isolated`} />
        </div>
        <div style={{ flex: '1 1 170px', display: 'flex' }}>
          <Stat label="MONITORED APIS" value={String(summary?.endpointMonitor.monitoredEndpointCount ?? 0)} sub={`${summary?.endpointMonitor.flaggedRequests ?? 0} flagged probes`} />
        </div>
        <div style={{ flex: '1 1 170px', display: 'flex' }}>
          <Stat label="KEY VAULT" value={`v${summary?.antiReverseEng.activeKeyVersion ?? 1}`} sub={`${summary?.antiReverseEng.artifactsProtected ?? 0} protected`} />
        </div>
        <div style={{ flex: '1 1 170px', display: 'flex' }}>
          <Stat label="TARPIT TRAPS" value={String(summary?.tarpit.activeTrapCount ?? 0)} sub={`${summary?.tarpit.totalStepsSolved ?? 0} loop steps`} />
        </div>
      </div>

      <MultiPageWorkspace
        label="Defense architecture workspaces"
        defaultPage="blockchain"
        pages={[
          {
            id: 'blockchain',
            label: 'Blockchain & Contracts',
            badge: summary?.blockchain.chainHeight ?? 0,
            tone: 'green',
            summary: 'Decentralized 5-validator quorum ledger, blinded privacy commitments, and smart-contract RBAC.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 16, padding: '14px 18px', display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap', justifyContent: 'space-between' }}>
                  <div style={{ display: 'flex', alignItems: 'center', gap: 14, flexWrap: 'wrap' }}>
                    <BlenderUiElement id="status-orb" size={64} />
                    <div>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                        <Badge tone={bc?.zeroDowntimeHealthy !== false ? 'green' : 'rose'}>
                          {bc?.zeroDowntimeHealthy !== false ? 'ZERO-DOWNTIME QUORUM' : 'QUORUM DEGRADED'}
                        </Badge>
                        <strong style={{ fontSize: 13.5, color: '#f8fafc' }}>Local 5-Validator Ed25519 Ledger + Solidity Contracts</strong>
                      </div>
                      <p style={{ margin: '4px 0 0', fontSize: 12, color: '#94a3b8' }}>
                        Contracts: <code>contracts/SentinelAccessControl.sol</code> &amp; <code>contracts/SentinelAuditLedger.sol</code>. Raw PII/IPs/firmware bytes are never written on-chain.
                      </p>
                    </div>
                  </div>
                  <button type="button" className="sf-btn" onClick={() => void loadAll()}>Refresh Chain</button>
                </div>

                {signedIn === false ? (
                  <Card style={{ marginTop: 0 }}><Empty title="Sign in for validator & block telemetry" hint="Summary quorum metrics and the Puzzle Tarpit Lab work without sign-in." /></Card>
                ) : bc && (
                  <>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10 }}>
                      {bc.validators.map((v) => (
                        <div key={v.id} className="sf-hw-card" style={{ padding: '11px 13px', borderColor: v.status === 'active' ? 'rgba(52,211,153,0.3)' : 'rgba(251,113,133,0.4)' }}>
                          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                            <strong style={{ fontSize: 12.5, color: '#f8fafc' }}>{v.id}</strong>
                            <Badge tone={v.status === 'active' ? 'green' : 'rose'}>{v.status.toUpperCase()}</Badge>
                          </div>
                          <div style={{ fontSize: 11.5, color: '#94a3b8', marginTop: 3 }}>{v.label}</div>
                          <div style={{ fontSize: 11, fontFamily: 'monospace', color: '#67e8f9', marginTop: 4 }}>
                            fp:{v.publicKeyFingerprint} · signed:{v.blocksSigned}
                          </div>
                          {v.status === 'isolated' && (
                            <button type="button" className="sf-btn" style={{ marginTop: 8, fontSize: 11, padding: '3px 8px' }} onClick={() => void restoreNode(v.id)}>
                              Restore Validator
                            </button>
                          )}
                        </div>
                      ))}
                    </div>

                    <Card style={{ marginTop: 0 }}>
                      <h3 style={{ margin: '0 0 10px', fontSize: 13, letterSpacing: 1.6, color: '#22d3ee' }}>SMART-CONTRACT POLICY SIMULATOR</h3>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                        <select className="sf-input" value={checkAction} onChange={(e) => setCheckAction(e.target.value)} style={{ maxWidth: 220 }}>
                          {bc.policies.map((p) => (
                            <option key={p.action} value={p.action}>{p.action} (min {p.minRole}{p.requiresAttestation ? ' + att' : ''})</option>
                          ))}
                        </select>
                        <input className="sf-input" value={checkAttId} onChange={(e) => setCheckAttId(e.target.value)} placeholder="Optional attestation ID" style={{ maxWidth: 220 }} />
                        <button
                          type="button"
                          className="sf-btn sf-btn-accent"
                          onClick={async () => {
                            const r = await apiFetch('/v1/defense/blockchain/check-access', {
                              method: 'POST',
                              headers: { 'Content-Type': 'application/json' },
                              body: JSON.stringify({ action: checkAction, attestationId: checkAttId || undefined }),
                            });
                            if (r.ok) setCheckResult(await r.json());
                          }}
                        >
                          Evaluate Contract
                        </button>
                        {checkResult && (
                          <Badge tone={checkResult.allowed ? 'green' : 'rose'}>
                            {checkResult.allowed ? 'ALLOW' : 'DENY'}: {checkResult.reason}
                          </Badge>
                        )}
                      </div>
                    </Card>

                    <Card style={{ marginTop: 0 }}>
                      <h3 style={{ margin: '0 0 10px', fontSize: 13, letterSpacing: 1.6, color: '#a855f7' }}>RECENT IMMUTABLE BLOCKS</h3>
                      <div style={{ overflowX: 'auto' }}>
                        <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                          <thead>
                            <tr style={{ textAlign: 'left', color: '#94a3b8', borderBottom: '1px solid rgba(148,163,184,0.16)' }}>
                              <th style={{ padding: 6 }}>Height</th>
                              <th style={{ padding: 6 }}>Merkle Root</th>
                              <th style={{ padding: 6 }}>Signatures</th>
                              <th style={{ padding: 6 }}>Entries</th>
                              <th style={{ padding: 6 }}>Proposer</th>
                            </tr>
                          </thead>
                          <tbody>
                            {bc.recentBlocks.map((b) => (
                              <tr key={b.height} style={{ borderBottom: '1px solid rgba(148,163,184,0.08)' }}>
                                <td style={{ padding: 6, fontFamily: 'monospace', color: '#f8fafc' }}>#{b.height}</td>
                                <td style={{ padding: 6, fontFamily: 'monospace', color: '#67e8f9' }}>{b.merkleRoot}…</td>
                                <td style={{ padding: 6 }}><Badge tone={b.quorumMet ? 'green' : 'amber'}>{b.signatureCount}/5</Badge></td>
                                <td style={{ padding: 6, color: '#cbd5e1' }}>{b.entryCount}</td>
                                <td style={{ padding: 6, color: '#94a3b8' }}>{b.proposerId}</td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    </Card>
                  </>
                )}
              </div>
            ),
          },
          {
            id: 'ai-incidents',
            label: 'AI Threat & Incidents',
            badge: ai?.totalIncidents ?? 0,
            tone: ai && ai.isolatedNodes.length > 0 ? 'rose' : 'amber',
            summary: 'Automated compromised-node isolation, risk scoring breakdowns, and downloadable incident reports.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
                  <button type="button" className="sf-btn sf-btn-accent" onClick={() => void runSimulateThreat()}>
                    Simulate Critical Threat &amp; Auto-Isolate
                  </button>
                  <button type="button" className="sf-btn" onClick={() => void loadAll()}>Refresh Incidents</button>
                  <span style={{ fontSize: 12, color: '#94a3b8' }}>Auto-isolation threshold: <b style={{ color: '#fbbf24' }}>{ai?.autoIsolateThreshold ?? 78}/100</b></span>
                </div>

                {ai && ai.isolatedNodes.length > 0 && (
                  <Card style={{ marginTop: 0, borderColor: 'rgba(251,113,133,0.4)' }}>
                    <h3 style={{ margin: '0 0 8px', fontSize: 13, color: '#fb7185' }}>CURRENTLY ISOLATED LOAD-BALANCER NODES</h3>
                    <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap' }}>
                      {ai.isolatedNodes.map((n) => (
                        <div key={n.nodeId} className="sf-hw-card" style={{ padding: '10px 12px', display: 'flex', alignItems: 'center', gap: 10 }}>
                          <div>
                            <strong style={{ color: '#f8fafc', fontSize: 12.5 }}>{n.nodeId}</strong>
                            <div style={{ fontSize: 11, color: '#94a3b8' }}>{n.reason}</div>
                          </div>
                          <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 9px' }} onClick={() => void restoreNode(n.nodeId)}>
                            Restore
                          </button>
                        </div>
                      ))}
                    </div>
                  </Card>
                )}

                {signedIn === false ? (
                  <Card style={{ marginTop: 0 }}><Empty title="Sign in to view incidents" hint="Authenticated Analyst/Admin sessions can simulate threats and download reports." /></Card>
                ) : !ai || ai.incidents.length === 0 ? (
                  <Card style={{ marginTop: 0 }}><Empty title="No threat incidents triggered yet" hint="Run the safe threat simulation above or trigger an endpoint probe to inspect auto-isolation." /></Card>
                ) : (
                  <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                    {ai.incidents.map((inc) => (
                      <Card key={inc.id} style={{ marginTop: 0 }}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 6 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                            <Badge tone={inc.severity === 'critical' ? 'rose' : inc.severity === 'high' ? 'amber' : 'cyan'}>{inc.id} · {inc.riskScore}/100</Badge>
                            <strong style={{ color: '#f8fafc', fontSize: 13.5 }}>{inc.title}</strong>
                          </div>
                          <button type="button" className="sf-btn" style={{ fontSize: 11.5, padding: '4px 10px' }} onClick={() => void downloadIncidentMd(inc.id)}>
                            Export .md
                          </button>
                        </div>
                        <p style={{ margin: '0 0 8px', fontSize: 12.5, color: '#cbd5e1' }}>{inc.summary}</p>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginBottom: 8 }}>
                          {inc.remediationSteps.map((s) => (
                            <span key={s.action} style={{ fontSize: 11, padding: '4px 8px', borderRadius: 8, background: 'rgba(15,23,42,0.7)', border: '1px solid rgba(148,163,184,0.18)', color: '#cbd5e1' }}>
                              <b style={{ color: s.priority === 'P0' ? '#fb7185' : '#67e8f9' }}>[{s.priority}]</b> {s.action}
                            </span>
                          ))}
                        </div>
                      </Card>
                    ))}
                  </div>
                )}
              </div>
            ),
          },
          {
            id: 'endpoints',
            label: 'API Endpoint Monitor',
            badge: ep?.monitoredEndpointCount ?? 0,
            tone: 'cyan',
            summary: 'Live traffic, error ratios, latency p95, and automated probe detections across every /v1/* route.',
            render: () => (
              <Card style={{ marginTop: 0 }}>
                <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: 10 }}>
                  <h3 style={{ margin: 0, fontSize: 13, letterSpacing: 1.6, color: '#22d3ee' }}>CONNECTED /v1/* ENDPOINT TELEMETRY</h3>
                  <button type="button" className="sf-btn" style={{ fontSize: 11.5, padding: '4px 10px' }} onClick={() => void loadAll()}>Refresh</button>
                </div>
                {signedIn === false ? (
                  <Empty title="Sign in for per-endpoint telemetry" hint="Requires read:audit permission." />
                ) : !ep || ep.endpoints.length === 0 ? (
                  <Empty title="No endpoints recorded yet" hint="Interact with any /v1/* route to populate live metrics." />
                ) : (
                  <div style={{ overflowX: 'auto' }}>
                    <table style={{ width: '100%', borderCollapse: 'collapse', fontSize: 12 }}>
                      <thead>
                        <tr style={{ textAlign: 'left', color: '#94a3b8', borderBottom: '1px solid rgba(148,163,184,0.16)' }}>
                          <th style={{ padding: 6 }}>Route</th>
                          <th style={{ padding: 6 }}>Reqs</th>
                          <th style={{ padding: 6 }}>2xx / 4xx / 5xx</th>
                          <th style={{ padding: 6 }}>Flagged</th>
                          <th style={{ padding: 6 }}>Avg / P95</th>
                        </tr>
                      </thead>
                      <tbody>
                        {ep.endpoints.slice(0, 25).map((row) => (
                          <tr key={row.key} style={{ borderBottom: '1px solid rgba(148,163,184,0.08)' }}>
                            <td style={{ padding: 6, fontFamily: 'monospace', color: '#f1f5f9' }}><b>{row.method}</b> {row.route}</td>
                            <td style={{ padding: 6, color: '#cbd5e1' }}>{row.requests}</td>
                            <td style={{ padding: 6, fontFamily: 'monospace', color: '#94a3b8' }}>{row.status2xx} / {row.status4xx} / {row.status5xx}</td>
                            <td style={{ padding: 6 }}>{row.flagged > 0 ? <Badge tone="rose">{row.flagged}</Badge> : <span style={{ color: '#64748b' }}>0</span>}</td>
                            <td style={{ padding: 6, fontFamily: 'monospace', color: '#67e8f9' }}>{row.avgLatencyMs} / {row.p95LatencyMs} ms</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            ),
          },
          {
            id: 'anti-re',
            label: 'Anti-RE & Key Vault',
            badge: are ? `v${are.activeKeyVersion}` : 'v1',
            tone: 'violet',
            summary: 'HKDF/AES-256-GCM envelope encryption, X25519/Ed25519 keys, string vaulting & control-flow flattening.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <Card style={{ marginTop: 0 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                      <BlenderUiElement id="lock-vault" size={56} />
                      <div>
                        <h3 style={{ margin: 0, fontSize: 13, letterSpacing: 1.6, color: '#a855f7' }}>ADVANCED ENCRYPTION KEY VAULT</h3>
                        <p style={{ margin: '3px 0 0', fontSize: 12, color: '#94a3b8' }}>
                          Active Key: <code>{are?.activeKeyId ?? '—'}</code> · Ed25519 fp: <code>{are?.signingKeyFingerprint ?? '—'}</code> · X25519 fp: <code>{are?.x25519KeyFingerprint ?? '—'}</code>
                        </p>
                      </div>
                    </div>
                    <button type="button" className="sf-btn sf-btn-accent" onClick={() => void rotateKey()}>Rotate Master Key</button>
                  </div>
                  <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 8 }}>
                    <input className="sf-input" value={modName} onChange={(e) => setModName(e.target.value)} placeholder="module_name.js" />
                    <button type="button" className="sf-btn" onClick={() => void runProtect()}>Obfuscate &amp; Encrypt Module →</button>
                  </div>
                  <textarea
                    className="sf-input"
                    rows={5}
                    value={modSource}
                    onChange={(e) => setModSource(e.target.value)}
                    style={{ width: '100%', marginTop: 10, fontFamily: 'monospace', fontSize: 12 }}
                  />
                </Card>

                {protectedOut && (
                  <Card style={{ marginTop: 0 }}>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
                      <Badge tone="green">ENTROPY {protectedOut.entropyBefore} → {protectedOut.entropyAfter}</Badge>
                      <Badge tone="cyan">{protectedOut.plaintextStringsVaulted} STRINGS VAULTED</Badge>
                      <Badge tone="violet">KEY {protectedOut.keyId}</Badge>
                    </div>
                    {protectedOut.puzzleGate && (
                      <p style={{ margin: '0 0 8px', fontSize: 12, color: '#cbd5e1' }}>
                        Puzzle Gate: {protectedOut.puzzleGate.description}
                      </p>
                    )}
                    <pre style={{ margin: 0, padding: 12, borderRadius: 10, background: 'rgba(2,6,23,0.8)', color: '#67e8f9', fontSize: 11.5, overflowX: 'auto' }}>
                      {protectedOut.protectedSourcePreview ?? '(binary-envelope mode)'}
                    </pre>
                  </Card>
                )}
              </div>
            ),
          },
          {
            id: 'tarpit',
            label: 'Puzzle Tarpit Lab',
            badge: summary?.tarpit.activeTrapCount ?? 0,
            tone: 'amber',
            summary: 'Stateless endless SHA-256 hashcash labyrinth trapping unauthorized scanners & reverse-engineers.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
                <Card style={{ marginTop: 0 }}>
                  <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 10 }}>
                    <div>
                      <h3 style={{ margin: 0, fontSize: 13, letterSpacing: 1.6, color: '#fbbf24' }}>ENDLESS PUZZLE TARPIT (LIVE SANDBOX)</h3>
                      <p style={{ margin: '3px 0 0', fontSize: 12, color: '#94a3b8' }}>
                        Stateless HMAC-signed cursor (zero server memory leak). Every solved stage unlocks the next decoy stage indefinitely.
                      </p>
                    </div>
                    <div style={{ display: 'flex', gap: 8 }}>
                      <button type="button" className="sf-btn" onClick={() => void fetchChallenge()}>Fetch Stage 0</button>
                      <button type="button" className="sf-btn sf-btn-accent" disabled={!challenge || solving} onClick={() => void stepSolveChallenge()}>
                        {solving ? 'Solving…' : 'Solve & Advance Loop →'}
                      </button>
                    </div>
                  </div>
                  {challenge && (
                    <div className="sf-hw-card" style={{ padding: 12, marginBottom: 10 }}>
                      <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                        <Badge tone="amber">STAGE {challenge.depth}</Badge>
                        <Badge tone="cyan">{challenge.difficultyBits}-BIT POW</Badge>
                        <code style={{ fontSize: 11.5, color: '#94a3b8' }}>seed={challenge.seed}</code>
                      </div>
                      <div style={{ fontSize: 11.5, color: '#cbd5e1', fontFamily: 'monospace' }}>
                        Decoy branches: {challenge.decoyControlFlow.map((d) => `${d.symbol}@${d.nextOffset}`).join(' | ')}
                      </div>
                    </div>
                  )}
                  {solveLog.length > 0 && (
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 4 }}>
                      {solveLog.map((line, i) => (
                        <div key={i} style={{ fontSize: 11.5, fontFamily: 'monospace', color: '#67e8f9' }}>{line}</div>
                      ))}
                    </div>
                  )}
                </Card>

                {tarpit && tarpit.trappedClients.length > 0 && (
                  <Card style={{ marginTop: 0 }}>
                    <h3 style={{ margin: '0 0 8px', fontSize: 13, color: '#fb7185' }}>TRAPPED SCANNER FINGERPRINTS</h3>
                    <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
                      {tarpit.trappedClients.map((c) => (
                        <div key={c.clientHash} className="sf-hw-card" style={{ padding: '8px 12px', display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 8 }}>
                          <span style={{ fontSize: 12, fontFamily: 'monospace', color: '#f1f5f9' }}>{c.clientHash} · {c.reason} · depth={c.depth}</span>
                          <button
                            type="button"
                            className="sf-btn"
                            style={{ fontSize: 11, padding: '3px 8px' }}
                            onClick={async () => {
                              await apiFetch('/v1/defense/tarpit/release', {
                                method: 'POST',
                                headers: { 'Content-Type': 'application/json' },
                                body: JSON.stringify({ clientHash: c.clientHash }),
                              });
                              void loadAll();
                            }}
                          >
                            Release
                          </button>
                        </div>
                      ))}
                    </div>
                  </Card>
                )}
              </div>
            ),
          },
        ]}
      />
    </div>
  );
}
