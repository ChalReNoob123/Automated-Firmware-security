'use client';
import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { Card, Badge, Empty, glassGlow } from '../components/ui';
import ProcessBanner from '../components/ProcessBanner';
import CveVerifyPanel from '../components/CveVerifyPanel';
import ManualCommandPanel from '../components/ManualCommandPanel';
import MultiPageWorkspace from '../components/MultiPageWorkspace';
import { apiFetch, getAccess } from '../lib/auth';
import { AttestField, SessionChip } from '../components/Gate';

const URGENCY: Record<string, 'rose' | 'amber' | 'green'> = { 'act-now': 'rose', triage: 'amber', clear: 'green' };

type Verdict = { advisoryId: string; exposed: boolean; urgency: string; detail: string; twinReRun: { firmwareRef: string; focus: string } | null };
type CheckOut = { checked: number; results: { verdict: Verdict; matches: { component: string; installedVersion: string; inRange: boolean; rangeNote: string }[] }[] };
type PatchOut = {
  similarity: number;
  verdict: string;
  evidence: string[];
  removedSinks: string[];
  remainingSinks: string[];
  addedSinks?: string[];
  addedSecrets?: string[];
  addedDebugInterfaces?: string[];
  suspiciousAdditions?: boolean;
};

type PkgVerifyOut = {
  authentic: boolean;
  signatureValid: boolean;
  digestValid: boolean;
  antiRollbackOk: boolean;
  encryptedEnvelope: boolean;
  backdoorIndicators: string[];
  verdict: string;
  reasons: string[];
  sha256: string;
};

const bufToHex = (buf: ArrayBuffer) =>
  Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');

export default function RadarClient() {
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [componentName, setComponentName] = useState('openssl');
  const [componentVer, setComponentVer] = useState('3.0.1');
  const [firmwareRef, setFirmwareRef] = useState('fw-target');
  const [nvdStatus, setNvdStatus] = useState('');
  const [checkOut, setCheckOut] = useState<CheckOut | null>(null);
  const [radarErr, setRadarErr] = useState('');
  const [radarBusy, setRadarBusy] = useState(false);

  const [oldFile, setOldFile] = useState<File | null>(null);
  const [newFile, setNewFile] = useState<File | null>(null);
  const [vulnSink, setVulnSink] = useState('strcpy');
  const [oldVer, setOldVer] = useState('1.0.0');
  const [newVer, setNewVer] = useState('1.0.1');
  const [patch, setPatch] = useState<PatchOut | null>(null);
  const [patchErr, setPatchErr] = useState('');
  const [busy, setBusy] = useState(false);

  // Signed & encrypted OTA package verification
  const [pkgFile, setPkgFile] = useState<File | null>(null);
  const [pkgSha, setPkgSha] = useState('');
  const [pkgSig, setPkgSig] = useState('');
  const [pkgPubKey, setPkgPubKey] = useState('');
  const [pkgCounter, setPkgCounter] = useState(1);
  const [pkgPrevCounter, setPkgPrevCounter] = useState(0);
  const [pkgOut, setPkgOut] = useState<PkgVerifyOut | null>(null);
  const [pkgErr, setPkgErr] = useState('');

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    getAccess().then((t) => setSignedIn(!!t));
  }, []);

  const pollLiveNvd = async () => {
    setRadarBusy(true);
    setRadarErr('');
    try {
      const r = await apiFetch('/v1/radar/poll', { method: 'POST', body: JSON.stringify({}) });
      const j = await r.json();
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `NVD HTTP ${r.status}`);
      const advisories = (j.advisories ?? []) as unknown[];
      setNvdStatus(`Pulled ${j.total ?? advisories.length} live NVD 2.0 advisories`);
      if (advisories.length > 0 && componentName.trim() && componentVer.trim()) {
        const cr = await apiFetch('/v1/radar/check', {
          method: 'POST',
          body: JSON.stringify({
            firmwareRef: firmwareRef.trim() || 'fw-target',
            sbom: [{ name: componentName.trim(), version: componentVer.trim() }],
            advisories: advisories.slice(0, 50),
          }),
        });
        const cj = await cr.json();
        if (!cr.ok) throw new Error((cj as { error?: string }).error ?? `check HTTP ${cr.status}`);
        setCheckOut(cj as CheckOut);
      }
    } catch (e) {
      setRadarErr((e as Error).message);
    } finally {
      setRadarBusy(false);
    }
  };

  const verifyBinaryPatch = async () => {
    if (!oldFile || !newFile) {
      setPatchErr('Select both the prior firmware build and the new patched firmware file.');
      return;
    }
    setBusy(true);
    setPatchErr('');
    setPatch(null);
    try {
      const attId = att || localStorage.getItem('sf_att') || '';
      if (!attId) throw new Error('Attestation required — register the device at /devices first.');
      const [oldBuf, newBuf] = await Promise.all([oldFile.arrayBuffer(), newFile.arrayBuffer()]);
      const oldText = new TextDecoder('latin1').decode(oldBuf.slice(0, 1_500_000));
      const newText = new TextDecoder('latin1').decode(newBuf.slice(0, 1_500_000));
      const r = await apiFetch('/v1/patch/verify', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          oldHex: bufToHex(oldBuf),
          newHex: bufToHex(newBuf),
          oldText,
          newText,
          vulnSink: vulnSink.trim() || undefined,
          oldVersion: oldVer.trim() || undefined,
          newVersion: newVer.trim() || undefined,
        }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setPatch(j as PatchOut);
    } catch (e) {
      setPatchErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const verifySignedPackage = async () => {
    if (!pkgFile) {
      setPkgErr('Select an OTA update package file to verify.');
      return;
    }
    setBusy(true);
    setPkgErr('');
    setPkgOut(null);
    try {
      const attId = att || localStorage.getItem('sf_att') || '';
      if (!attId) throw new Error('Attestation required — register the device at /devices first.');
      const buf = await pkgFile.arrayBuffer();
      const r = await apiFetch('/v1/patch/verify-package', {
        method: 'POST',
        headers: { 'x-attestation-id': attId },
        body: JSON.stringify({
          payloadHex: bufToHex(buf),
          version: newVer.trim() || '1.0.0',
          rollbackCounter: Number(pkgCounter),
          previousCounter: Number(pkgPrevCounter),
          sha256: pkgSha.trim(),
          segment: 'production-iot',
          signatureBase64: pkgSig.trim(),
          publicKeyPem: pkgPubKey.trim(),
        }),
      });
      const j = await r.json();
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setPkgOut(j as PkgVerifyOut);
    } catch (e) {
      setPkgErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ProcessBanner
        moduleTag="N-DAY CVE RADAR & PATCH PROOF"
        title="Live NVD 2.0 Advisory Polling, Online Verification & Patch Diff Proof"
        summary="Polls NVD 2.0 advisories against firmware SBOMs, checks any individual CVE/CVSS ID online to separate known disclosures from novel zero-days, and verifies binary patches remove sinks without introducing backdoors."
        engines={['NVD 2.0 + CIRCL', 'SBOM Version Match', 'Binary Diff Proof', 'OTA Signature Guard']}
        steps={[
          { label: 'Poll or Verify', detail: 'Match fresh NVD 2.0 feeds against SBOM packages or verify single CVE IDs live.' },
          { label: 'Zero-Day Fallback', detail: 'If a CVE does not exist online, inspects CWE mechanics and remediation controls.' },
          { label: 'Patch Diff', detail: 'Compare original vs patched firmware to prove unsafe sinks were eliminated cleanly.' },
          { label: 'Signed Manifest', detail: 'Validate Ed25519/anti-rollback envelope integrity on OTA update bundles.' },
        ]}
      />
      <MultiPageWorkspace
        label="CVE Radar & Patch Proof pages"
        pages={[
          {
            id: 'cve-check',
            label: 'Online CVE & Zero-Day Lookup',
            category: 'Intelligence',
            tone: 'cyan',
            summary: 'Query NVD 2.0, MITRE CVE, and CIRCL in real time or analyze zero-day CWE fallback mechanics.',
            render: () => (
              <CveVerifyPanel
                defaultCve="CVE-2023-0286"
                title="LIVE INTERNET CVE / CVSS CHECKER + ZERO-DAY MECHANICS"
              />
            ),
          },
          {
            id: 'nvd-radar',
            label: 'NVD 2.0 SBOM Radar',
            category: 'Matching',
            tone: 'violet',
            badge: checkOut ? checkOut.results.filter((r) => r.matches.length > 0).length : undefined,
            summary: 'Poll NVD 2.0 feeds and match advisories against installed firmware SBOM components.',
            render: () => (
              <motion.div initial={false} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4 }}>
                <Card style={{ marginTop: 0 }}>
                  <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginBottom: 6 }}>
                    <h2 style={{ margin: 0 }}>Live N-day CVE Radar</h2>
                    <Badge tone="violet">NVD 2.0 LIVE</Badge>
                  </div>
                  <p style={{ color: '#cbd5e1', fontSize: 14, lineHeight: 1.65, margin: '0 0 12px' }}>
                    Query the live NVD 2.0 API and match fresh advisories against your real firmware SBOM component without demo fixtures.
                  </p>
                  <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12, alignItems: 'center' }}>
                    <SessionChip signedIn={signedIn} cta="Sign in to poll NVD" />
                    <input value={firmwareRef} onChange={(e) => setFirmwareRef(e.target.value)} placeholder="Firmware ref" className="sf-input" style={{ maxWidth: 150 }} />
                    <input value={componentName} onChange={(e) => setComponentName(e.target.value)} placeholder="Component (e.g. openssl)" className="sf-input" style={{ maxWidth: 180 }} />
                    <input value={componentVer} onChange={(e) => setComponentVer(e.target.value)} placeholder="Version" className="sf-input" style={{ maxWidth: 120 }} />
                    <button type="button" className="sf-btn sf-btn-accent" onClick={() => void pollLiveNvd()} disabled={radarBusy || signedIn !== true}>
                      {radarBusy ? 'Polling NVD…' : 'Poll NVD 2.0 & Match'}
                    </button>
                  </div>
                  {nvdStatus && <p style={{ color: '#6ee7b7', fontSize: 12.5, margin: '0 0 8px' }}>{nvdStatus}</p>}
                  {radarErr && <p role="alert" style={{ color: '#f87171', fontSize: 13 }}>{radarErr}</p>}
                  {!checkOut && !radarErr && <Empty title="Ready for live NVD 2.0 query" hint="Enter your SBOM component and poll NVD 2.0 to evaluate real exposure." />}
                  {checkOut?.results.filter((r) => r.matches.length > 0).map(({ verdict, matches }) => (
                    <div key={verdict.advisoryId} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: '12px 16px', marginBottom: 10 }}>
                      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                        <code style={{ color: '#fff' }}>{verdict.advisoryId}</code>
                        <Badge tone={URGENCY[verdict.urgency] ?? 'gray'}>{verdict.urgency.toUpperCase()}</Badge>
                      </div>
                      <div style={{ fontSize: 13.5, marginTop: 6 }}>{verdict.detail}</div>
                      {matches.map((m) => (
                        <div key={m.component} style={{ fontSize: 12.5, color: '#94a3b8', marginTop: 2 }}>
                          {m.component}@{m.installedVersion} — {m.rangeNote}
                        </div>
                      ))}
                    </div>
                  ))}
                </Card>
              </motion.div>
            ),
          },
          {
            id: 'patch-proof',
            label: 'Patch Diff & Signed OTA',
            category: 'Supply Chain',
            tone: patch?.verdict === 'patched' || pkgOut?.authentic ? 'green' : 'amber',
            badge: patch || pkgOut ? 'CHECKED' : undefined,
            summary: 'Verify binary patches remove unsafe sinks cleanly and validate Ed25519/anti-rollback OTA manifests.',
            render: () => (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
                <motion.div initial={false} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4 }}>
                  <Card style={{ marginTop: 0 }}>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginBottom: 6 }}>
                      <h2 style={{ margin: 0 }}>Fake Patch &amp; Backdoor Verification</h2>
                      <Badge tone="cyan">BINARY DIFF + BACKDOOR GUARD</Badge>
                    </div>
                    <p style={{ color: '#cbd5e1', fontSize: 14, lineHeight: 1.65, margin: '0 0 12px' }}>
                      Upload the prior and patched firmware images to prove the target sink was eliminated and no backdoor sinks, secrets, or debug ports were injected.
                    </p>
                    <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginBottom: 12, alignItems: 'center' }}>
                      <SessionChip signedIn={signedIn} cta="Sign in to verify" />
                      <AttestField att={att} onChange={setAtt} />
                      <label style={{ fontSize: 12, color: '#cbd5e1' }}>
                        Old build: <input type="file" onChange={(e) => setOldFile(e.target.files?.[0] ?? null)} />
                      </label>
                      <label style={{ fontSize: 12, color: '#cbd5e1' }}>
                        New build: <input type="file" onChange={(e) => setNewFile(e.target.files?.[0] ?? null)} />
                      </label>
                      <input value={vulnSink} onChange={(e) => setVulnSink(e.target.value)} placeholder="Target sink (e.g. strcpy)" className="sf-input" style={{ maxWidth: 150 }} />
                      <input value={oldVer} onChange={(e) => setOldVer(e.target.value)} placeholder="Old ver" className="sf-input" style={{ maxWidth: 90 }} />
                      <input value={newVer} onChange={(e) => setNewVer(e.target.value)} placeholder="New ver" className="sf-input" style={{ maxWidth: 90 }} />
                      <button type="button" className="sf-btn sf-btn-accent" onClick={() => void verifyBinaryPatch()} disabled={busy || signedIn !== true}>
                        Verify Binary Patch
                      </button>
                    </div>
                    {patchErr && <p role="alert" style={{ color: '#f87171', fontSize: 13 }}>{patchErr}</p>}
                    {patch && (
                      <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: '12px 16px', borderColor: patch.verdict === 'patched' ? 'rgba(52,211,153,0.4)' : 'rgba(244,63,94,0.4)' }}>
                        <Badge tone={patch.verdict === 'patched' ? 'green' : 'rose'}>{String(patch.verdict).toUpperCase()}</Badge>
                        <span style={{ marginLeft: 10, fontSize: 13, color: '#94a3b8' }}>similarity {patch.similarity}</span>
                        <ul style={{ fontSize: 13.5, margin: '8px 0 0', paddingLeft: 18 }}>
                          {patch.evidence.map((e) => (
                            <li key={e}>{e}</li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </Card>
                </motion.div>

                <motion.div initial={false} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.4, delay: 0.08 }}>
                  <Card style={{ marginTop: 0 }}>
                    <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginBottom: 6 }}>
                      <h2 style={{ margin: 0 }}>Signed &amp; Encrypted Update Protocol</h2>
                      <Badge tone="green">ED25519 + ANTI-ROLLBACK</Badge>
                    </div>
                    <p style={{ color: '#cbd5e1', fontSize: 14, lineHeight: 1.65, margin: '0 0 12px' }}>
                      Verify an OTA firmware update package against its Ed25519 signature, SHA-256 manifest digest, monotonic rollback counter, and backdoor scanner before segment rollout.
                    </p>
                    <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10, marginBottom: 12 }}>
                      <input type="file" onChange={(e) => setPkgFile(e.target.files?.[0] ?? null)} />
                      <input value={pkgSha} onChange={(e) => setPkgSha(e.target.value)} placeholder="Expected SHA-256 (64 hex)" className="sf-input" />
                      <input type="number" value={pkgCounter} onChange={(e) => setPkgCounter(Number(e.target.value))} placeholder="Rollback counter" className="sf-input" />
                      <input type="number" value={pkgPrevCounter} onChange={(e) => setPkgPrevCounter(Number(e.target.value))} placeholder="Active device counter" className="sf-input" />
                      <input value={pkgSig} onChange={(e) => setPkgSig(e.target.value)} placeholder="Ed25519 Signature (Base64)" className="sf-input" />
                      <textarea value={pkgPubKey} onChange={(e) => setPkgPubKey(e.target.value)} placeholder="Ed25519 Public Key PEM" rows={2} className="sf-input" />
                    </div>
                    <button type="button" className="sf-btn sf-btn-accent" onClick={() => void verifySignedPackage()} disabled={busy || signedIn !== true}>
                      Verify Update Package
                    </button>
                    {pkgErr && <p role="alert" style={{ color: '#f87171', fontSize: 13, marginTop: 8 }}>{pkgErr}</p>}
                    {pkgOut && (
                      <div className="sf-glass" style={{ borderRadius: 12, padding: '12px 16px', marginTop: 10 }}>
                        <Badge tone={pkgOut.authentic ? 'green' : 'rose'}>{pkgOut.verdict.toUpperCase()}</Badge>
                        <span style={{ marginLeft: 10, fontSize: 12.5, color: '#94a3b8' }}>
                          sig={String(pkgOut.signatureValid)} · sha={String(pkgOut.digestValid)} · rollback={String(pkgOut.antiRollbackOk)}
                        </span>
                        {pkgOut.reasons.length > 0 && (
                          <ul style={{ fontSize: 13, margin: '8px 0 0', paddingLeft: 18 }}>
                            {pkgOut.reasons.map((r) => (
                              <li key={r}>{r}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}
                  </Card>
                </motion.div>
              </div>
            ),
          },
          {
            id: 'cli',
            label: 'Manual Radar CLI',
            category: 'CLI',
            tone: 'neutral',
            summary: 'Reproduce NVD 2.0 polls, SBOM matching, and binary patch diff verification from your shell.',
            render: () => <ManualCommandPanel compact moduleKey="radar" />,
          },
        ]}
      />
    </div>
  );
}
