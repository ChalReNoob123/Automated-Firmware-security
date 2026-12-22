'use client';
import { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';
import { Badge, Card, Code, glassGlow } from './components/ui';
import ProcessBanner from './components/ProcessBanner';
import ManualCommandPanel from './components/ManualCommandPanel';
import MultiPageWorkspace from './components/MultiPageWorkspace';
import BlenderUiElement from './components/BlenderUiElement';
import { apiFetch, getAccess } from './lib/auth';
import { buildIntakeMarkdownReport, runLocalBinaryTriage, type BinaryTriageReport } from './lib/binaryTriage';

// Round 33 — firmware intake.
//
// This is the first surface in the product where bytes from an actual target
// device enter the system. Upload posts the raw image (octet-stream, not base64
// JSON), then queues a real pipeline run over it: acquisition → unpack →
// strings-based static → SBOM. Findings produced by that run are persisted and
// each one links straight to its evidence page.
//
// What this deliberately does NOT do: pretend to fuzz the image. Discovery and
// fuzzing need a call graph or a harness; running the demo harness against a
// real image would emit invented crashes. Those stages stay limited to the
// labeled demo profile, and the copy here says so.

type Device = { id: string; name: string; transport: string };
type RunFinding = { id: string; title: string; confidence: string; priority: number };
type RunDoc = {
  status: 'queued' | 'running' | 'done' | 'failed';
  error?: string;
  findingsCount?: number;
  findings?: RunFinding[];
  removed?: string[];
  artifacts?: {
    elf?: { valid: boolean; machine?: string; bits?: number; endian?: string };
    hardening?: { pie: boolean; nxStack: boolean | null; relro: boolean; issues: string[] } | null;
    entropy?: { overallEntropy: number; highEntropyRegions: number; suspiciousPacking: boolean };
    gzipMembers?: number;
    bombSuspected?: boolean;
    components?: number;
    sbomComponents?: { name: string; version: string; purl?: string }[];
    intel?: {
      frameworks: string[];
      toolchains: string[];
      weakCrypto: string[];
      networkExposure: string[];
      attackSurfaceScore: number;
      exploitMitigationPosture: string;
      recommendations: string[];
    };
    symbolic?: {
      exploitableCount: number;
      guardedCount: number;
      overflowRisks: number;
      formatRisks: number;
      accuracyBoost: number;
    };
    crypto?: {
      postureScore: number;
      grade: string;
      findings: { id: string; severity: string; title: string }[];
    };
    kernel?: {
      hardeningScore: number;
      insecureDaemons: string[];
      kernelFlags: string[];
      findings: { id: string; severity: string; title: string }[];
    };
    executiveSummary?: {
      overallRiskScore: number;
      grade: string;
      confirmedFindings: number;
      exploitableSymbolicPaths: number;
      suppressedFalsePositives: number;
      cryptoPostureScore: number;
      kernelHardeningScore: number;
      topActions: string[];
    };
    zeroDayHeuristics?: {
      riskScore: number;
      factors: {
        id: string;
        category: string;
        severity: 'critical' | 'high' | 'medium';
        cwe: string;
        title: string;
        evidence: string;
        lineNumber: number | null;
        heuristicScore: number;
        exploitationConcept: string;
        remediation: string;
      }[];
      process: {
        stage: string;
        algorithm: string;
        inputsAnalyzed: string[];
        checksExecuted: number;
        decisionRule: string;
      };
    };
    mlReport?: {
      modelId: string;
      version: string;
      latencyMs: number;
      riskScore: number;
      probability: number;
      logisticProbability: number;
      mlpProbability: number;
      confidence: number;
      riskTier: 'critical' | 'high' | 'medium' | 'low';
      predictedVulnerable: boolean;
      categories: { category: string; label?: string; probability: number; flagged: boolean }[];
      attributions: { feature: string; value: number; contribution: number; direction: 'risk' | 'mitigation' }[];
    };
    processTrace?: {
      stage: string;
      algorithm: string;
      inputsAnalyzed: string[];
      checksExecuted: number;
      decisionRule: string;
    }[];
    sha256?: string;
  };
  stageStatus?: Record<string, string>;
};

const MAX_BYTES = 16 * 1024 * 1024;
const POLL_MS = 500;
const POLL_TRIES = 90;

const human = (n: number) => (n >= 1024 * 1024 ? `${(n / 1024 / 1024).toFixed(2)} MB` : n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const CONF_TONE: Record<string, 'green' | 'amber' | 'gray'> = { Confirmed: 'green', Likely: 'amber', Unconfirmed: 'gray' };

export default function FirmwareIntake({ embedded = false }: { embedded?: boolean } = {}) {
  const reduced = useSafeReducedMotion();
  const fileRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [version, setVersion] = useState('');
  const [devices, setDevices] = useState<Device[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [busy, setBusy] = useState(false);
  const [phase, setPhase] = useState('');
  const [err, setErr] = useState('');
  const [triage, setTriage] = useState<BinaryTriageReport | null>(null);
  const [triaging, setTriaging] = useState(false);
  const [result, setResult] = useState<{ firmwareId: string; sha256: string; bytes: number; run?: RunDoc } | null>(null);

  const downloadFile = (filename: string, content: string, mime: string) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  useEffect(() => {
    void (async () => {
      try {
        const tok = await getAccess();
        if (!tok) return;
        const r = await apiFetch('/v1/devices');
        if (!r.ok) return;
        const j = (await r.json()) as { devices?: Device[] };
        setDevices(j.devices ?? []);
      } catch {
        /* no device list — the upload still works unattributed to a target */
      }
    })();
  }, []);

  const pick = (f: File | null) => {
    setErr('');
    setResult(null);
    setTriage(null);
    if (!f) {
      setFile(null);
      return;
    }
    if (f.size === 0) return setErr('That file is empty.');
    if (f.size > MAX_BYTES) return setErr(`Image is ${human(f.size)} — the intake cap is 16 MB.`);
    setFile(f);
    // sensible default version from the filename: vendor-1.4.2.bin → vendor-1.4.2
    setVersion((v) => v || f.name.replace(/\.[a-z0-9]{1,8}$/i, '').slice(0, 64));
    setTriaging(true);
    void f
      .arrayBuffer()
      .then((buf) => runLocalBinaryTriage(f.name, buf))
      .then((rep) => {
        setTriage(rep);
      })
      .catch(() => {
        /* local triage is best-effort; upload still proceeds */
      })
      .finally(() => setTriaging(false));
  };

  const exportIntakeJson = () => {
    const payload = {
      schema: 'sentinelforge.firmware-intake.report/v1',
      exportedAt: new Date().toISOString(),
      fileName: file?.name ?? triage?.fileName ?? 'firmware.bin',
      version: version || 'unspecified',
      localTriage: triage,
      serverResult: result,
    };
    downloadFile(`intake-${(version || 'firmware').replace(/[^a-z0-9._-]/gi, '_')}.json`, JSON.stringify(payload, null, 2), 'application/json');
  };

  const exportIntakeMd = () => {
    const md = buildIntakeMarkdownReport({
      fileName: file?.name ?? triage?.fileName ?? 'firmware.bin',
      version,
      triage,
      firmwareId: result?.firmwareId,
      sha256: result?.sha256,
      bytes: result?.bytes,
      run: result?.run,
    });
    downloadFile(`intake-${(version || 'firmware').replace(/[^a-z0-9._-]/gi, '_')}.md`, md, 'text/markdown');
  };

  const analyse = async () => {
    if (!file) return;
    setBusy(true);
    setErr('');
    setResult(null);
    setPhase('uploading');
    try {
      const att = localStorage.getItem('sf_att') ?? '';
      if (!att) throw new Error('Attestation required — register and attest the target at /devices first.');
      const buf = await file.arrayBuffer();
      const qs = new URLSearchParams({ version: version.trim() || 'unspecified' });
      if (deviceId) qs.set('deviceId', deviceId);
      const up = await apiFetch(`/v1/firmware?${qs.toString()}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/octet-stream', 'x-attestation-id': att },
        body: buf,
      });
      const uj = (await up.json().catch(() => ({}))) as { id?: string; sha256?: string; bytes?: number; error?: string };
      if (!up.ok || !uj.id) throw new Error(uj.error ?? `upload HTTP ${up.status}`);
      setResult({ firmwareId: uj.id, sha256: uj.sha256 ?? '', bytes: uj.bytes ?? file.size });

      setPhase('queueing run');
      const q = await apiFetch('/v1/pipeline/runs', {
        method: 'POST',
        headers: { 'x-attestation-id': att },
        body: JSON.stringify({ firmwareId: uj.id }),
      });
      const qj = (await q.json().catch(() => ({}))) as { runId?: string; error?: string };
      if (!q.ok || !qj.runId) throw new Error(qj.error ?? `queue HTTP ${q.status}`);

      setPhase('analysing');
      let doc: RunDoc | null = null;
      for (let i = 0; i < POLL_TRIES; i++) {
        await new Promise((res) => setTimeout(res, POLL_MS));
        const g = await apiFetch(`/v1/pipeline/runs/${qj.runId}`);
        if (!g.ok) continue;
        doc = (await g.json()) as RunDoc;
        if (doc.status === 'done' || doc.status === 'failed') break;
      }
      if (!doc) throw new Error('The run did not report back — check /dashboard for the ledger.');
      if (doc.status === 'failed') throw new Error(doc.error || 'The engine failed on this image.');
      setResult((r) => ({ firmwareId: r?.firmwareId ?? uj.id!, sha256: r?.sha256 ?? uj.sha256 ?? '', bytes: r?.bytes ?? file.size, run: doc ?? undefined }));
      setPhase('');
    } catch (e) {
      setErr((e as Error).message);
      setPhase('');
    } finally {
      setBusy(false);
      if (fileRef.current) fileRef.current.value = '';
    }
  };

  const run = result?.run;

  const uploadCard = (
    <Card style={{ marginTop: 0 }}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap', marginBottom: 12 }}>
        <h2 style={{ margin: 0, fontSize: 14, letterSpacing: 2, color: '#22d3ee', flex: 1 }}>FIRMWARE INTAKE</h2>
        <Badge tone="cyan">REAL BYTES</Badge>
        {embedded && (
          <a href="/intake" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px' }}>
            Full Intake Workspace →
          </a>
        )}
      </div>
      <p style={{ color: '#94a3b8', fontSize: 12.5, lineHeight: 1.6, margin: '0 0 14px', maxWidth: 760 }}>
        Drop an image from the target device. The run hashes it, analyzes Shannon entropy and ELF protections (PIE/NX/RELRO),
        checks for gzip decompression bombs, extracts CycloneDX SBOM component versions, and scans carved strings for secrets
        and dangerous sinks — filing every evidence-backed verdict into the queue.
      </p>

      <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
        <input
          ref={fileRef}
          type="file"
          onChange={(e) => pick(e.target.files?.[0] ?? null)}
          style={{ display: 'none' }}
          id={embedded ? 'sf-firmware-file-embedded' : 'sf-firmware-file'}
        />
        <label className="sf-btn" htmlFor={embedded ? 'sf-firmware-file-embedded' : 'sf-firmware-file'} style={{ cursor: 'pointer' }}>
          {file ? 'Choose another image' : 'Choose image'}
        </label>
        <input
          className="sf-input"
          placeholder="version (e.g. gw200-1.4.2)"
          value={version}
          onChange={(e) => setVersion(e.target.value)}
          style={{ width: 210 }}
          aria-label="firmware version"
        />
        <select
          className="sf-input"
          value={deviceId}
          onChange={(e) => setDeviceId(e.target.value)}
          aria-label="target device"
          style={{ minWidth: 190 }}
        >
          <option value="">No target device</option>
          {devices.map((d) => (
            <option key={d.id} value={d.id}>
              {d.name} · {d.transport}
            </option>
          ))}
        </select>
        <button className="sf-btn sf-btn-accent" onClick={() => void analyse()} disabled={!file || busy}>
          {busy ? `${phase.toUpperCase()}…` : 'Upload & analyse'}
        </button>
      </div>

      <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', marginTop: 8, fontSize: 11.5, color: '#64748b' }}>
        <span>{file ? `${file.name} · ${human(file.size)}` : 'No image selected · 16 MB cap'}</span>
        <span>Needs a signed-in session and an attestation from /devices.</span>
      </div>

      {busy && (
        <motion.div
          initial={reduced ? false : { opacity: 0 }}
          animate={{ opacity: 1 }}
          style={{ marginTop: 14, height: 3, borderRadius: 2, background: 'rgba(255,255,255,0.08)', overflow: 'hidden' }}
        >
          <motion.div
            animate={reduced ? { width: '100%' } : { x: ['-40%', '140%'] }}
            transition={reduced ? undefined : { duration: 1.1, repeat: Infinity, ease: 'easeInOut' }}
            style={{ width: '40%', height: '100%', background: 'linear-gradient(90deg, transparent, #22d3ee, transparent)' }}
          />
        </motion.div>
      )}

      {err && <p role="alert" style={{ color: '#f87171', fontSize: 13, margin: '12px 0 0' }}>{err}</p>}

      {triaging && (
        <div role="status" style={{ marginTop: 12, fontSize: 12, color: '#67e8f9', fontFamily: 'ui-monospace, monospace' }}>
          Running local SHA-256, header magic, entropy-window, and string triage…
        </div>
      )}

      {triage && (
        <div
          className="sf-glass"
          onPointerMove={glassGlow}
          style={{ marginTop: 14, borderRadius: 12, padding: '12px 14px', borderColor: triage.packedSuspected || triage.secretHints.length > 0 ? 'rgba(245,158,11,0.35)' : 'rgba(56,189,248,0.25)' }}
        >
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
            <Badge tone="cyan">LOCAL PRE-UPLOAD TRIAGE</Badge>
            <Badge tone={triage.packedSuspected ? 'amber' : 'green'}>
              ENTROPY {triage.overallEntropy}/8.0{triage.packedSuspected ? ' · PACKED?' : ''}
            </Badge>
            <span style={{ fontSize: 11.5, color: '#94a3b8' }}>
              {triage.detected.format} ({triage.detected.details}) · {triage.asciiStringCount} strings · {triage.elapsedMs}ms
            </span>
            <div style={{ marginLeft: 'auto', display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              <button type="button" className="sf-btn" style={{ padding: '3px 9px', fontSize: 11, minHeight: 26 }} onClick={exportIntakeJson}>
                Export JSON
              </button>
              <button type="button" className="sf-btn" style={{ padding: '3px 9px', fontSize: 11, minHeight: 26 }} onClick={exportIntakeMd}>
                Export Markdown
              </button>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap', fontSize: 11.5, color: '#cbd5e1', fontFamily: 'ui-monospace, monospace', marginBottom: 8 }}>
            <span>SHA-256: <Code>{triage.sha256.slice(0, 24)}…</Code></span>
            <span>MAGIC: <Code>{triage.magicHex.slice(0, 23)}</Code></span>
            {triage.components.length > 0 && <span>STACK: {triage.components.slice(0, 4).join(', ')}</span>}
          </div>

          {/* Sliding-window Shannon entropy strip */}
          <div aria-label="Binary entropy heatmap across file offsets" style={{ display: 'flex', gap: 2, height: 18, alignItems: 'flex-end', marginBottom: 8 }}>
            {triage.entropyWindows.map((win) => {
              const pct = Math.max(8, Math.min(100, Math.round((win.entropy / 8) * 100)));
              const color = win.entropy >= 7.2 ? '#fb7185' : win.entropy >= 6.0 ? '#fcd34d' : win.entropy >= 3.5 ? '#22d3ee' : '#334155';
              return (
                <div
                  key={win.offset}
                  title={`offset 0x${win.offset.toString(16)} (${win.length}B): ${win.entropy}/8.0`}
                  style={{ flex: 1, height: `${pct}%`, background: color, borderRadius: '2px 2px 0 0', minWidth: 2 }}
                />
              );
            })}
          </div>

          {triage.flags.length > 0 && (
            <div style={{ display: 'grid', gap: 5 }}>
              {triage.flags.map((fl, i) => (
                <div key={`${fl.category}-${i}`} style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 11.5 }}>
                  <Badge tone={fl.severity === 'critical' ? 'rose' : fl.severity === 'high' ? 'amber' : fl.severity === 'medium' ? 'violet' : 'gray'}>
                    {fl.severity.toUpperCase()}
                  </Badge>
                  <strong style={{ color: '#e2e8f0' }}>{fl.title}</strong>
                  <span style={{ color: '#94a3b8' }}>{fl.evidence}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {result && (
        <div className="sf-glass" onPointerMove={glassGlow} style={{ marginTop: 16, borderRadius: 12, padding: '14px 16px' }}>
          <div style={{ display: 'flex', gap: 16, flexWrap: 'wrap', alignItems: 'center', fontSize: 12, color: '#94a3b8' }}>
            <span>
              SHA-256 <Code>{result.sha256.slice(0, 16)}…</Code>
            </span>
            <span>
              SIZE <b style={{ color: '#e2e8f0' }}>{human(result.bytes)}</b>
            </span>
            <a className="sf-btn" href={`/emulator?firmware=${encodeURIComponent(result.firmwareId)}`} style={{ fontSize: 11, padding: '4px 10px' }}>
              Boot twin on this image →
            </a>
            <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} onClick={exportIntakeJson}>
              Export Report (.json)
            </button>
            <button type="button" className="sf-btn" style={{ fontSize: 11, padding: '4px 10px', minHeight: 28 }} onClick={exportIntakeMd}>
              Export Report (.md)
            </button>
            {run?.artifacts?.elf && (
              <span>
                ELF{' '}
                <b style={{ color: run.artifacts.elf.valid ? '#6ee7b7' : '#94a3b8' }}>
                  {run.artifacts.elf.valid
                    ? `${run.artifacts.elf.machine ?? '?'} ${run.artifacts.elf.bits ?? '?'}-bit ${run.artifacts.elf.endian ?? ''}`
                    : 'not an ELF header'}
                </b>
              </span>
            )}
            {run?.artifacts && (
              <span>
                SBOM <b style={{ color: '#e2e8f0' }}>{run.artifacts.components ?? 0}</b> · GZ{' '}
                <b style={{ color: '#e2e8f0' }}>{run.artifacts.gzipMembers ?? 0}</b>
                {run.artifacts.bombSuspected && <Badge tone="rose">GZ BOMB BLOCKED</Badge>}
              </span>
            )}
            {run?.artifacts?.entropy && (
              <span>
                ENTROPY{' '}
                <b style={{ color: run.artifacts.entropy.suspiciousPacking ? '#fcd34d' : '#6ee7b7' }}>
                  {run.artifacts.entropy.overallEntropy}/8 ({run.artifacts.entropy.highEntropyRegions} high windows)
                </b>
              </span>
            )}
            {run?.artifacts?.hardening && (
              <span>
                ELF SEC{' '}
                <b style={{ color: run.artifacts.hardening.issues.length ? '#fcd34d' : '#6ee7b7' }}>
                  PIE={String(run.artifacts.hardening.pie)} RELRO={String(run.artifacts.hardening.relro)}
                </b>
              </span>
            )}
            {run && (
              <span>
                FINDINGS <b style={{ color: '#e2e8f0' }}>{run.findingsCount ?? 0}</b>
              </span>
            )}
          </div>

          {run?.stageStatus && (
            <div style={{ marginTop: 12, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {Object.entries(run.stageStatus).map(([stage, st]) => (
                <span
                  key={stage}
                  style={{
                    fontSize: 10.5,
                    fontFamily: 'ui-monospace, monospace',
                    letterSpacing: 0.5,
                    padding: '3px 8px',
                    borderRadius: 999,
                    border: `1px solid ${st === 'done' ? 'rgba(110,231,183,0.35)' : 'rgba(148,163,184,0.25)'}`,
                    color: st === 'done' ? '#6ee7b7' : '#64748b',
                  }}
                >
                  {stage}:{st}
                </span>
              ))}
            </div>
          )}
        </div>
      )}
    </Card>
  );

  if (embedded) {
    return uploadCard;
  }

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
      <ProcessBanner
        moduleTag="FIRMWARE INTAKE PIPELINE"
        title="SHA-256 Ingestion, Unpack, ELF/Entropy, Crypto, Kernel & Symbolic Pipeline"
        summary="Streams raw firmware bytes under an attestation token, computes SHA-256 integrity, enforces gzip-bomb protection, extracts CycloneDX SBOMs, and executes static, zero-day heuristic, crypto, kernel, and symbolic stages."
        engines={['SHA-256 + Unpack', 'ELF & Entropy', 'Zero-Day Heuristics', 'Symbolic + Crypto']}
        inputsLabel="Raw firmware binary (≤ 16 MB octet-stream), version tag & x-attestation-id"
        outputsLabel="Persisted findings, CycloneDX SBOM, Zero-Day Heuristics & stage Process Trace"
        steps={[
          { label: 'Ingest & Hash', detail: 'Verify attestation scope, compute SHA-256 digest, and defend against decompression bombs.' },
          { label: 'ELF & Entropy', detail: 'Inspect PIE/NX/RELRO hardening flags and detect packed/encrypted high-entropy windows.' },
          { label: 'Heuristic & Taint', detail: 'Run zero-day pattern heuristics (CWE-78/120/367/502/190), crypto, and kernel checks.' },
          { label: 'Corroborate', detail: 'Persist evidence-backed findings with explicit per-stage process metadata.' },
        ]}
      />
      <MultiPageWorkspace
        label="Firmware intake pages"
        pages={[
          {
            id: 'upload',
            label: 'Ingest & Upload',
            badge: run?.stageStatus ? `${Object.keys(run.stageStatus).length} stages` : undefined,
            summary: 'Stream raw firmware binaries (up to 16 MB) under attestation, compute SHA-256, and view live pipeline stage status.',
            render: () => uploadCard,
          },
          {
            id: 'intelligence',
            label: 'Binary, SBOM & Crypto',
            badge: run?.artifacts?.components ?? 0,
            summary: 'Extracted CycloneDX SBOM components, attack surface intelligence, symbolic taint, crypto, and kernel checks.',
            render: () => (
              <Card style={{ marginTop: 0 }}>
                {!result ? (
                  <p style={{ margin: 0, fontSize: 13, color: '#94a3b8' }}>
                    Upload a firmware binary on the Ingest &amp; Upload sub-page to inspect SBOM packages, binary hardening, crypto posture, and kernel audit results.
                  </p>
                ) : (
                  <>
                    {run?.artifacts?.sbomComponents?.length ? (
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                        {run.artifacts.sbomComponents.map((c) => (
                          <Badge key={`${c.name}@${c.version}`} tone="cyan">
                            {c.name}@{c.version}
                          </Badge>
                        ))}
                      </div>
                    ) : (
                      <p style={{ margin: 0, fontSize: 12.5, color: '#94a3b8' }}>No CycloneDX SBOM packages detected in this binary.</p>
                    )}

                    {run?.artifacts?.intel && (
                      <div style={{ marginTop: 12, padding: '10px 12px', borderRadius: 10, background: 'rgba(15,23,42,0.55)', fontSize: 12 }}>
                        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginBottom: 6 }}>
                          <b style={{ color: '#22d3ee', letterSpacing: 1 }}>BINARY INTELLIGENCE</b>
                          <Badge tone={run.artifacts.intel.attackSurfaceScore >= 50 ? 'rose' : run.artifacts.intel.attackSurfaceScore >= 20 ? 'amber' : 'green'}>
                            EXPOSURE {run.artifacts.intel.attackSurfaceScore}/100
                          </Badge>
                          <span style={{ color: '#94a3b8' }}>Posture: {run.artifacts.intel.exploitMitigationPosture}</span>
                          {run.artifacts.intel.frameworks.length > 0 && (
                            <span style={{ color: '#cbd5e1' }}>RTOS/Stack: {run.artifacts.intel.frameworks.join(', ')}</span>
                          )}
                        </div>
                        {run.artifacts.intel.weakCrypto.length > 0 && (
                          <div style={{ color: '#fca5a5' }}>Weak crypto: {run.artifacts.intel.weakCrypto.join(', ')}</div>
                        )}
                        {run.artifacts.intel.networkExposure.length > 0 && (
                          <div style={{ color: '#fcd34d' }}>Network surfaces: {run.artifacts.intel.networkExposure.join(', ')}</div>
                        )}
                        {run.artifacts.intel.recommendations.length > 0 && (
                          <ul style={{ margin: '6px 0 0', paddingLeft: 16, color: '#94a3b8' }}>
                            {run.artifacts.intel.recommendations.slice(0, 3).map((rec) => (
                              <li key={rec}>{rec}</li>
                            ))}
                          </ul>
                        )}
                      </div>
                    )}

                    {(run?.artifacts?.executiveSummary || run?.artifacts?.symbolic || run?.artifacts?.crypto || run?.artifacts?.kernel) && (
                      <div style={{ marginTop: 12, padding: '12px 14px', borderRadius: 12, background: 'rgba(2,6,23,0.7)', border: '1px solid rgba(34,211,238,0.2)', fontSize: 12 }}>
                        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
                          <b style={{ color: '#a5f3fc', letterSpacing: 1 }}>SYMBOLIC · CRYPTO · KERNEL CORRELATION</b>
                          {run.artifacts.executiveSummary && (
                            <Badge tone={run.artifacts.executiveSummary.overallRiskScore >= 50 ? 'rose' : run.artifacts.executiveSummary.overallRiskScore >= 20 ? 'amber' : 'green'}>
                              GRADE {run.artifacts.executiveSummary.grade} ({run.artifacts.executiveSummary.overallRiskScore}/100 RISK)
                            </Badge>
                          )}
                        </div>
                        <div style={{ display: 'flex', gap: 12, flexWrap: 'wrap', color: '#cbd5e1' }}>
                          {run.artifacts.symbolic && (
                            <span>
                              Symbolic: <b style={{ color: run.artifacts.symbolic.exploitableCount ? '#fca5a5' : '#6ee7b7' }}>{run.artifacts.symbolic.exploitableCount} exploitable</b> · {run.artifacts.symbolic.guardedCount} guarded ({run.artifacts.symbolic.accuracyBoost}% precision)
                            </span>
                          )}
                          {run.artifacts.crypto && (
                            <span>
                              Crypto: <b style={{ color: run.artifacts.crypto.postureScore >= 75 ? '#6ee7b7' : '#fcd34d' }}>{run.artifacts.crypto.grade} ({run.artifacts.crypto.postureScore}/100)</b>
                            </span>
                          )}
                          {run.artifacts.kernel && (
                            <span>
                              Kernel: <b style={{ color: run.artifacts.kernel.hardeningScore >= 75 ? '#6ee7b7' : '#fca5a5' }}>{run.artifacts.kernel.hardeningScore}/100</b>
                              {run.artifacts.kernel.insecureDaemons.length ? ` (${run.artifacts.kernel.insecureDaemons.join(', ')})` : ''}
                            </span>
                          )}
                        </div>
                        {run.artifacts.executiveSummary?.topActions?.length ? (
                          <ul style={{ margin: '6px 0 0', paddingLeft: 16, color: '#94a3b8' }}>
                            {run.artifacts.executiveSummary.topActions.slice(0, 3).map((act) => (
                              <li key={act}>{act}</li>
                            ))}
                          </ul>
                        ) : null}
                      </div>
                    )}
                  </>
                )}
              </Card>
            ),
          },
          {
            id: 'zeroday',
            label: 'Zero-Day & Findings',
            badge: run?.findings?.length ?? 0,
            summary: 'Zero-day heuristic factors, per-stage process explanation trace, and persisted firmware findings.',
            render: () => (
              <Card style={{ marginTop: 0 }}>
                {!result ? (
                  <p style={{ margin: 0, fontSize: 13, color: '#94a3b8' }}>
                    Upload and analyse a firmware binary first to review zero-day heuristic scores, pipeline stage traces, and findings.
                  </p>
                ) : (
                  <>
                    {run?.artifacts?.zeroDayHeuristics && (
                      <div
                        style={{
                          padding: '12px 14px',
                          borderRadius: 12,
                          background: 'rgba(15,23,42,0.72)',
                          border: '1px solid rgba(244,63,94,0.28)',
                          fontSize: 12,
                        }}
                      >
                        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
                          <b style={{ color: '#fda4af', letterSpacing: 1 }}>ZERO-DAY HEURISTIC ENGINE</b>
                          <Badge
                            tone={
                              run.artifacts.zeroDayHeuristics.riskScore >= 60
                                ? 'rose'
                                : run.artifacts.zeroDayHeuristics.riskScore >= 25
                                  ? 'amber'
                                  : 'green'
                            }
                          >
                            RISK {run.artifacts.zeroDayHeuristics.riskScore}/100
                          </Badge>
                          <span style={{ color: '#94a3b8' }}>
                            {run.artifacts.zeroDayHeuristics.factors.length} factor(s) ·{' '}
                            {run.artifacts.zeroDayHeuristics.process.checksExecuted} checks
                          </span>
                        </div>
                        {run.artifacts.zeroDayHeuristics.factors.length === 0 ? (
                          <p style={{ margin: 0, color: '#6ee7b7' }}>No zero-day heuristic risk patterns triggered.</p>
                        ) : (
                          <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                            {run.artifacts.zeroDayHeuristics.factors.map((fac) => (
                              <div
                                key={fac.id}
                                style={{
                                  padding: '8px 10px',
                                  borderRadius: 8,
                                  background: 'rgba(2,6,23,0.65)',
                                  border: '1px solid rgba(148,163,184,0.14)',
                                }}
                              >
                                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', alignItems: 'center' }}>
                                  <Badge tone={fac.severity === 'critical' ? 'rose' : fac.severity === 'high' ? 'amber' : 'gray'}>
                                    {fac.severity.toUpperCase()}
                                  </Badge>
                                  <Badge tone="cyan">{fac.cwe}</Badge>
                                  <b style={{ color: '#f8fafc' }}>{fac.title}</b>
                                  <span style={{ color: '#94a3b8', marginLeft: 'auto' }}>
                                    score {fac.heuristicScore}/100{fac.lineNumber !== null ? ` · line ${fac.lineNumber}` : ''}
                                  </span>
                                </div>
                                <div style={{ color: '#cbd5e1', marginTop: 4, fontFamily: 'ui-monospace, monospace', fontSize: 11.5 }}>
                                  Evidence: {fac.evidence}
                                </div>
                                <div style={{ color: '#94a3b8', marginTop: 4 }}>
                                  <strong style={{ color: '#e2e8f0' }}>Exploit concept:</strong> {fac.exploitationConcept}
                                </div>
                                <div style={{ color: '#6ee7b7', marginTop: 3 }}>
                                  <strong>Remediation:</strong> {fac.remediation}
                                </div>
                              </div>
                            ))}
                          </div>
                        )}
                      </div>
                    )}

                    {run?.artifacts?.mlReport && (
                      <div
                        className="sf-glass"
                        style={{
                          marginTop: 12,
                          padding: 12,
                          borderRadius: 12,
                          borderColor:
                            run.artifacts.mlReport.riskTier === 'critical'
                              ? 'rgba(244,63,94,0.42)'
                              : run.artifacts.mlReport.riskTier === 'high'
                                ? 'rgba(251,191,36,0.38)'
                                : 'rgba(34,211,238,0.32)',
                        }}
                      >
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 8 }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
                            <BlenderUiElement id="packet-pulse" size={48} />
                            <div>
                              <div style={{ display: 'flex', alignItems: 'center', gap: 6, flexWrap: 'wrap' }}>
                                <strong style={{ fontSize: 12.5, color: '#f8fafc', letterSpacing: 0.6 }}>
                                  REAL-TIME ML ENSEMBLE VERDICT
                                </strong>
                                <Badge
                                  tone={
                                    run.artifacts.mlReport.riskTier === 'critical'
                                      ? 'rose'
                                      : run.artifacts.mlReport.riskTier === 'high'
                                        ? 'amber'
                                        : run.artifacts.mlReport.riskTier === 'medium'
                                          ? 'cyan'
                                          : 'green'
                                  }
                                >
                                  {run.artifacts.mlReport.riskTier.toUpperCase()} · {run.artifacts.mlReport.riskScore}/100
                                </Badge>
                              </div>
                              <div style={{ fontSize: 11.5, color: '#94a3b8', marginTop: 2 }}>
                                Model <code>{run.artifacts.mlReport.modelId}</code> · {run.artifacts.mlReport.latencyMs.toFixed(2)} ms · Streamed to Live ML Monitor
                              </div>
                            </div>
                          </div>
                          <a href="/ml" className="sf-btn" style={{ fontSize: 11.5, padding: '4px 10px' }}>
                            Open ML Monitor →
                          </a>
                        </div>
                        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                          {run.artifacts.mlReport.attributions.slice(0, 5).map((attr) => (
                            <Badge key={attr.feature} tone={attr.direction === 'risk' ? 'rose' : 'green'}>
                              {attr.feature} ({attr.direction === 'risk' ? '+' : ''}{attr.contribution.toFixed(2)})
                            </Badge>
                          ))}
                        </div>
                      </div>
                    )}

                    {run?.artifacts?.processTrace && run.artifacts.processTrace.length > 0 && (
                      <details open style={{ marginTop: 12 }}>
                        <summary style={{ cursor: 'pointer', fontSize: 12, color: '#67e8f9', letterSpacing: 1 }}>
                          PER-STAGE PROCESS EXPLANATION TRACE ({run.artifacts.processTrace.length} STAGES)
                        </summary>
                        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(230px, 1fr))', gap: 8, marginTop: 8 }}>
                          {run.artifacts.processTrace.map((pt) => (
                            <div key={pt.stage} className="sf-hw-card" style={{ padding: '9px 11px', fontSize: 11.5 }}>
                              <div style={{ display: 'flex', justifyContent: 'space-between', gap: 6 }}>
                                <strong style={{ color: '#67e8f9', fontFamily: 'monospace' }}>{pt.stage}</strong>
                                <span style={{ color: '#94a3b8' }}>{pt.checksExecuted} checks</span>
                              </div>
                              <div style={{ color: '#e2e8f0', marginTop: 3 }}>{pt.algorithm}</div>
                              <div style={{ color: '#94a3b8', marginTop: 3 }}>{pt.decisionRule}</div>
                            </div>
                          ))}
                        </div>
                      </details>
                    )}

                    {run?.findings?.length ? (
                      <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 12 }}>
                        {run.findings.map((f, i) => (
                          <motion.a
                            key={f.id}
                            href={`/findings/${f.id}`}
                            initial={reduced ? false : { opacity: 0, x: -8 }}
                            animate={{ opacity: 1, x: 0 }}
                            transition={{ delay: 0.04 * Math.min(i, 10), duration: 0.4 }}
                            style={{ display: 'flex', gap: 10, alignItems: 'center', textDecoration: 'none', color: 'inherit', fontSize: 12.5, padding: '7px 10px', borderRadius: 8, background: 'rgba(148,163,184,0.05)' }}
                          >
                            <b style={{ color: '#fff', minWidth: 32, fontFamily: 'ui-monospace, monospace' }}>P{f.priority}</b>
                            <span style={{ flex: 1 }}>{f.title}</span>
                            <Badge tone={CONF_TONE[f.confidence] ?? 'gray'}>{f.confidence.toUpperCase()}</Badge>
                            <span aria-hidden style={{ color: '#22d3ee' }}>›</span>
                          </motion.a>
                        ))}
                      </div>
                    ) : (
                      run && <p style={{ fontSize: 12.5, color: '#6ee7b7', margin: '12px 0 0' }}>No findings — the carved strings tripped no secret or sink rule.</p>
                    )}

                    {run?.removed?.length ? (
                      <p style={{ fontSize: 12, color: '#fcd34d', margin: '10px 0 0' }}>
                        Dropped {run.removed.length} stale verdict{run.removed.length === 1 ? '' : 's'} from the previous run:{' '}
                        {run.removed.join(', ')}
                      </p>
                    ) : null}
                  </>
                )}
              </Card>
            ),
          },
          {
            id: 'cli',
            label: 'Manual Intake CLI',
            summary: 'Copyable curl commands to upload firmware binaries and poll pipeline runs manually.',
            render: () => <ManualCommandPanel compact moduleKey="intake" />,
          },
        ]}
      />
    </div>
  );
}
