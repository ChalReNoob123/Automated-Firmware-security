'use client';
import { useEffect, useRef, useState } from 'react';
import { motion } from 'framer-motion';
import { apiFetch, getAccess } from './lib/auth';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';
import { AttestField, SessionChip } from './components/Gate';
import { Badge, glassGlow } from './components/ui';
import { BrandMark } from './components/BrandLogo';
import ProcessBanner from './components/ProcessBanner';
import CveVerifyPanel from './components/CveVerifyPanel';
import { sfxComplete, sfxDeny, sfxSelect } from './audio/sfx';
import { triggerHaptic } from './lib/xrControls';

type PlaybookId = 'zero-day-deep-hunt' | 'full-device-sweep' | 'boot-and-fuzz-twin' | 'audit-endpoints' | 'triage-and-verify';
type AutoStep = { id: string; title: string; status: 'done' | 'skipped' | 'warn'; detail: string; href?: string };
type HelpSection = { section: string; path: string; howToUse: string };
type DeviceItem = { id: string; name: string; transport: string };
type FirmwareItem = { id: string; version: string; bytes: number; deviceId?: string | null };

type Msg = {
  role: 'you' | 'copilot';
  text: string;
  cites?: { server: string; tool: string }[];
  options?: { label: string; message: string }[];
  suggestedPlaybook?: PlaybookId;
  helpSections?: HelpSection[];
  steps?: AutoStep[];
  sessionId?: string;
};

const SECTION_GUIDE_CARDS: { title: string; href: string; badge: string; tip: string }[] = [
  { title: '1. Devices', href: '/devices', badge: 'USB+RF', tip: 'Select detected USB/Wi-Fi/BLE hardware, click Attest to mint an authorization token, or run Sweep Fleet.' },
  { title: '2. Firmware Intake', href: '/intake', badge: 'SBOM+ELF', tip: 'Upload .bin/.img/.elf images to run static sinks, hardcoded secret scanning, and SBOM extraction.' },
  { title: '3. Device Lab', href: '/lab', badge: '0-Day', tip: 'Inspect syscalls/ADB/radio buses, paste runtime symbols, and inspect Taint Chains & Entropy Matrices.' },
  { title: '4. Emulator', href: '/emulator', badge: 'QEMU Twin', tip: 'Boot twin targets bound to firmware, inject custom TLV/format payloads, and save replayable snapshots.' },
  { title: '5. Attack Sim', href: '/attacks', badge: 'Terminal', tip: 'Queue multiple scenarios and watch automated terminal execution record crashes to Reports.' },
  { title: '6. CVE Radar', href: '/radar', badge: 'NVD 2.0', tip: 'Correlate NVD advisories against SBOM components for instant act-now vs triage verdicts.' },
  { title: '7. Reports', href: '/reports', badge: 'VEX+PDF', tip: 'Select a target device, verify CVEs on the internet, review attack timelines, and export Markdown/VEX/PDF.' },
];

const WELCOME_MSG: Msg = {
  role: 'copilot',
  text: 'Autonomous Security Copilot online. Select a target device below to run end-to-end Zero-Day automation, ask how to use any SentinelForge section efficiently, or verify any CVE/CVSS ID live against internet registries.',
};

const PLAYBOOKS: { id: PlaybookId; title: string; desc: string; requiresAttest: boolean }[] = [
  {
    id: 'zero-day-deep-hunt',
    title: 'Zero-Day Deep Hunt',
    desc: 'Pipeline + Twin fuzz + Symbolic/Taint + BLE/MQTT state fuzz + Online CVE check & Report log',
    requiresAttest: true,
  },
  {
    id: 'full-device-sweep',
    title: 'Full Device Sweep',
    desc: 'Pipeline SBOM scan + Twin boot + MCP fuzz + Endpoint audit + SIEM',
    requiresAttest: true,
  },
  {
    id: 'boot-and-fuzz-twin',
    title: 'Boot & Fuzz Twin',
    desc: 'Provision Digital Twin + snapshot + 500-exec MCP fuzzing',
    requiresAttest: true,
  },
  {
    id: 'audit-endpoints',
    title: 'Audit All Endpoints',
    desc: 'Probe every registered IoT device transport, ports & TLS posture',
    requiresAttest: true,
  },
  {
    id: 'triage-and-verify',
    title: 'Triage & SIEM Check',
    desc: 'Rank findings, inspect call-graph taint & verify SIEM/Watchdog',
    requiresAttest: false,
  },
];

const QUICK_PROMPTS = [
  'how do I use each section',
  'automate zero-day deep hunt',
  'verify CVE-2020-11896 online',
  'check SIEM alerts & chain health',
  'trace taint to sinks',
  'run a fuzz campaign',
];

export default function CopilotPanel() {
  const reduced = useSafeReducedMotion();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [devices, setDevices] = useState<DeviceItem[]>([]);
  const [deviceId, setDeviceId] = useState('');
  const [firmwares, setFirmwares] = useState<FirmwareItem[]>([]);
  const [firmwareId, setFirmwareId] = useState('');
  const [probeText, setProbeText] = useState('');
  const [showGuide, setShowGuide] = useState(true);
  const [input, setInput] = useState('');
  const [msgs, setMsgs] = useState<Msg[]>([WELCOME_MSG]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');
  const aliveRef = useRef(true);

  useEffect(() => {
    aliveRef.current = true;
    return () => {
      aliveRef.current = false;
    };
  }, []);

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    void getAccess().then(async (t) => {
      setSignedIn(!!t);
      if (!t) return;
      try {
        const [dr, fr] = await Promise.all([apiFetch('/v1/devices'), apiFetch('/v1/firmware')]);
        const dList = dr.ok ? (((await dr.json()) as { devices?: DeviceItem[] }).devices ?? []) : [];
        const fList = fr.ok ? (((await fr.json()) as { firmware?: FirmwareItem[] }).firmware ?? []) : [];
        setDevices(dList);
        setFirmwares(fList);
        const pickedDev = dList[0]?.id ?? '';
        setDeviceId(pickedDev);
        setFirmwareId(fList.find((f) => f.deviceId === pickedDev)?.id ?? fList[0]?.id ?? '');
      } catch {
        /* empty org still uses triage & interactive guide */
      }
    });
  }, []);

  const runAutomation = async (playbook: PlaybookId) => {
    if (busy) return;
    setBusy(true);
    setErr('');
    sfxSelect();
    triggerHaptic('select');
    const label = PLAYBOOKS.find((p) => p.id === playbook)?.title ?? playbook;
    setMsgs((m) => [...m.slice(-59), { role: 'you', text: `Execute automation playbook: ${label}` }]);

    try {
      const attId = att.trim() || localStorage.getItem('sf_att') || '';
      const r = await apiFetch('/v1/copilot/automate', {
        method: 'POST',
        headers: attId ? { 'x-attestation-id': attId } : {},
        body: JSON.stringify({
          playbook,
          ...(deviceId ? { deviceId } : {}),
          ...(firmwareId ? { firmwareId } : {}),
          ...(probeText.trim() ? { probeText: probeText.trim() } : {}),
          ...(attId ? { attestationId: attId } : {}),
        }),
      });
      const j = (await r.json().catch(() => ({}))) as {
        error?: string;
        summary?: string;
        steps?: AutoStep[];
        citations?: { server: string; tool: string }[];
        sessionId?: string;
      };
      if (!aliveRef.current) return;
      if (r.status === 401) {
        setSignedIn(false);
        setMsgs((m) => [...m.slice(-59), { role: 'copilot', text: 'Sign in at /login before executing automation playbooks.' }]);
        return;
      }
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (j.sessionId) localStorage.setItem('sf_last_session', j.sessionId);
      setMsgs((m) => [
        ...m.slice(-59),
        {
          role: 'copilot',
          text: j.summary ?? `${label} completed.`,
          cites: j.citations,
          steps: j.steps,
          sessionId: j.sessionId,
        },
      ]);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const sendText = async (q: string) => {
    if (!q.trim() || busy) return;
    setBusy(true);
    setErr('');
    setInput('');
    sfxSelect();
    triggerHaptic('tap');
    setMsgs((m) => [...m.slice(-59), { role: 'you', text: q }]);
    try {
      const r = await apiFetch('/v1/copilot/chat', { method: 'POST', body: JSON.stringify({ message: q }) });
      const j = await r.json().catch(() => ({}));
      if (!aliveRef.current) return;
      if (r.status === 401) {
        setSignedIn(false);
        setMsgs((m) => [...m.slice(-59), { role: 'copilot', text: 'That needs a signed-in session — sign in at /login, then ask again.' }]);
        return;
      }
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setSignedIn(true);
      const jj = j as {
        reply: string;
        citations?: { server: string; tool: string }[];
        clarify?: { label: string; message: string }[];
        suggestedPlaybook?: PlaybookId;
        helpSections?: HelpSection[];
      };
      setMsgs((m) => [
        ...m.slice(-59),
        {
          role: 'copilot',
          text: jj.reply,
          cites: jj.citations,
          options: jj.clarify,
          suggestedPlaybook: jj.suggestedPlaybook,
          helpSections: jj.helpSections,
        },
      ]);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      if (!aliveRef.current) return;
      sfxDeny();
      setErr((e as Error).message);
    } finally {
      if (aliveRef.current) setBusy(false);
    }
  };

  const exportMarkdown = () => {
    const md = msgs
      .map((m) => {
        const citeLine = m.cites?.length ? `\n> MCP Citations: ${m.cites.map((c) => `${c.server}/${c.tool}`).join(', ')}` : '';
        const stepLines = m.steps?.length ? '\n' + m.steps.map((s) => `- **[${s.status.toUpperCase()}] ${s.title}:** ${s.detail}`).join('\n') : '';
        return `### ${m.role === 'you' ? 'Operator' : 'SentinelForge Copilot'}\n${m.text}${stepLines}${citeLine}`;
      })
      .join('\n\n');
    const blob = new Blob([md], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinelforge-copilot-automation.md';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 18, maxWidth: 1080 }}>
      <ProcessBanner
        moduleTag="COPILOT · MCP + ZERO-DAY ORCHESTRATOR"
        title="Guided Operator Help & Autonomous Multi-Engine Security Automation"
        summary="Combines MCP tool execution (Symbolic Taint, Fuzzing, Graph Paths, EPSS) with one-click zero-day sweeps, live online CVE/CVSS checking, and section-by-section workflow guidance."
        engines={['Symbolic MCP', 'Fuzz MCP', 'NVD/CIRCL Online', 'Zero-Day Playbooks']}
        steps={[
          { label: 'Select Target', detail: 'Bind an attested device + uploaded firmware (and optional runtime probe symbols) below.' },
          { label: 'Execute Playbook', detail: 'Runs static/SBOM extraction, QEMU twin snapshot, BLE/MQTT fuzzing, and taint correlation.' },
          { label: 'Online CVE Check', detail: 'Checks CVE/CVSS existence in NVD 2.0 / CIRCL and explains exploitation mechanics + fixes.' },
          { label: 'Interactive Guide', detail: 'Click any section guide card below or ask Copilot how to operate any module effectively.' },
        ]}
      />

      {/* Interactive Section Efficiency Guide */}
      <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 18, padding: 16 }}>
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginBottom: showGuide ? 12 : 0 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
            <Badge tone="cyan">SECTION HELP CENTER</Badge>
            <strong style={{ color: '#e2e8f0', fontSize: 13 }}>How to Use Every SentinelForge Workspace Efficiently</strong>
          </div>
          <button type="button" className="sf-btn" style={{ padding: '4px 10px', fontSize: 11.5 }} onClick={() => setShowGuide((v) => !v)}>
            {showGuide ? 'Hide Guide −' : 'Show Section Guide +'}
          </button>
        </div>
        {showGuide && (
          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(215px, 1fr))', gap: 10 }}>
            {SECTION_GUIDE_CARDS.map((card) => (
              <div key={card.href} className="sf-hw-card" style={{ padding: '10px 12px' }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: 6, justifyContent: 'space-between' }}>
                  <a href={card.href} style={{ color: '#f8fafc', fontWeight: 700, fontSize: 12.5, textDecoration: 'none' }}>
                    {card.title} →
                  </a>
                  <Badge tone="violet">{card.badge}</Badge>
                </div>
                <p style={{ margin: '5px 0 0', fontSize: 11.5, color: '#94a3b8', lineHeight: 1.45 }}>{card.tip}</p>
              </div>
            ))}
          </div>
        )}
      </motion.section>

      {/* Autonomous Playbook Dock */}
      <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 18, padding: 18 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
          <BrandMark size={24} />
          <strong style={{ color: '#22d3ee', fontSize: 12.5, letterSpacing: 1.8 }}>AUTONOMOUS WORKFLOW ENGINE</strong>
          <SessionChip signedIn={signedIn} cta="Sign in to automate" />
          <AttestField att={att} onChange={setAtt} />
        </div>

        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 12, alignItems: 'center' }}>
          <select
            className="sf-input"
            aria-label="copilot target device"
            value={deviceId}
            onChange={(e) => {
              const id = e.target.value;
              setDeviceId(id);
              const linked = firmwares.find((f) => f.deviceId === id)?.id;
              if (linked) setFirmwareId(linked);
            }}
            style={{ flex: '1 1 200px', fontSize: 12.5 }}
          >
            <option value="">{devices.length ? 'Select device target…' : 'Org default scope'}</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>{d.name} ({d.transport.toUpperCase()})</option>
            ))}
          </select>
          <select
            className="sf-input"
            aria-label="copilot firmware image"
            value={firmwareId}
            onChange={(e) => setFirmwareId(e.target.value)}
            style={{ flex: '1 1 200px', fontSize: 12.5 }}
          >
            <option value="">No firmware attached</option>
            {firmwares.map((f) => (
              <option key={f.id} value={f.id}>v{f.version} ({Math.max(1, Math.round(f.bytes / 1024))}KB)</option>
            ))}
          </select>
          <input
            className="sf-input"
            placeholder="Optional bug/taint symbols (e.g. recv -> strcpy; uart_read -> system)"
            value={probeText}
            onChange={(e) => setProbeText(e.target.value)}
            style={{ flex: '2 1 280px', fontSize: 12.5 }}
          />
        </div>

        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(200px, 1fr))', gap: 10 }}>
          {PLAYBOOKS.map((pb) => (
            <button
              key={pb.id}
              type="button"
              disabled={busy || signedIn !== true}
              onClick={() => void runAutomation(pb.id)}
              className="sf-glass sf-card-hover"
              onPointerMove={glassGlow}
              style={{
                textAlign: 'left',
                borderRadius: 12,
                padding: '12px 14px',
                cursor: busy || signedIn !== true ? 'not-allowed' : 'pointer',
                color: 'inherit',
                display: 'flex',
                flexDirection: 'column',
                gap: 4,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                <strong style={{ fontSize: 13, color: '#f1f5f9' }}>{pb.title}</strong>
                <Badge tone={pb.requiresAttest ? 'violet' : 'cyan'}>{pb.requiresAttest ? 'ATTESTED' : 'LIVE'}</Badge>
              </div>
              <span style={{ fontSize: 11.5, color: '#94a3b8', lineHeight: 1.45 }}>{pb.desc}</span>
            </button>
          ))}
        </div>
      </motion.section>

      {/* Interactive Chat & Execution Trace */}
      <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 20, padding: 22 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, marginBottom: 14, flexWrap: 'wrap' }}>
          <span style={{ fontSize: 11.5, letterSpacing: 2, color: '#7dd3fc', fontFamily: 'monospace' }}>MCP AGENT CONSOLE</span>
          <div style={{ marginLeft: 'auto', display: 'flex', gap: 8 }}>
            <button type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={exportMarkdown} disabled={msgs.length <= 1}>
              Export .md
            </button>
            <button type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => setMsgs([WELCOME_MSG])} disabled={msgs.length <= 1}>
              Clear
            </button>
          </div>
        </div>

        <div style={{ display: 'flex', flexDirection: 'column', gap: 12, minHeight: 240, maxHeight: 480, overflowY: 'auto', marginBottom: 14, paddingRight: 4 }}>
          {msgs.map((m, i) => (
            <motion.div
              key={i}
              initial={reduced ? false : { opacity: 0, y: 8 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.25 }}
              style={{
                alignSelf: m.role === 'you' ? 'flex-end' : 'flex-start',
                background: m.role === 'you' ? 'linear-gradient(100deg, rgba(8,145,178,0.35), rgba(124,58,237,0.35))' : 'rgba(15,23,42,0.75)',
                border: m.role === 'you' ? '1px solid rgba(34,211,238,0.32)' : '1px solid rgba(255,255,255,0.09)',
                borderRadius: 14,
                padding: '12px 15px',
                maxWidth: '92%',
                whiteSpace: 'pre-wrap',
                fontSize: 13.5,
                lineHeight: 1.6,
              }}
            >
              {m.role === 'copilot' && (
                <div style={{ fontSize: 10.5, letterSpacing: 2, color: '#22d3ee', marginBottom: 6 }}>COPILOT · MCP + ZERO-DAY AGENT</div>
              )}
              {m.text}

              {m.steps && m.steps.length > 0 && (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 6, marginTop: 10 }}>
                  {m.steps.map((s) => (
                    <div key={s.id} style={{ padding: '8px 10px', borderRadius: 8, background: 'rgba(2,6,23,0.65)', border: '1px solid rgba(255,255,255,0.07)', fontSize: 12.5 }}>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
                        <Badge tone={s.status === 'done' ? 'green' : s.status === 'warn' ? 'amber' : 'gray'}>{s.status.toUpperCase()}</Badge>
                        <strong style={{ color: '#e2e8f0' }}>{s.title}</strong>
                        {s.href && (
                          <a href={s.href} style={{ color: '#22d3ee', fontSize: 11.5, marginLeft: 'auto' }}>
                            open →
                          </a>
                        )}
                      </div>
                      <div style={{ color: '#94a3b8', marginTop: 4 }}>{s.detail}</div>
                    </div>
                  ))}
                </div>
              )}

              {m.suggestedPlaybook && (
                <div style={{ marginTop: 10 }}>
                  <button type="button" className="sf-btn sf-btn-accent" style={{ fontSize: 12, padding: '6px 12px' }} disabled={busy} onClick={() => void runAutomation(m.suggestedPlaybook!)}>
                    Execute {m.suggestedPlaybook} now →
                  </button>
                </div>
              )}

              {m.cites && m.cites.length > 0 && (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                  {m.cites.map((c, ci) => (
                    <Badge key={`${c.server}-${c.tool}-${ci}`} tone="cyan">
                      {c.server}/{c.tool}
                    </Badge>
                  ))}
                </div>
              )}

              {m.options && m.options.length > 0 && (
                <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 10 }}>
                  {m.options.map((o) => (
                    <button key={o.label} className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => void sendText(o.message)} disabled={busy}>
                      {o.label}
                    </button>
                  ))}
                </div>
              )}
            </motion.div>
          ))}
          {busy && (
            <div style={{ color: '#94a3b8', fontSize: 13, display: 'flex', gap: 6, alignItems: 'center' }}>
              <span className="sf-typing">
                <span />
                <span />
                <span />
              </span>{' '}
              executing workflow &amp; MCP tools…
            </div>
          )}
        </div>

        {err && <p style={{ color: '#f87171', fontSize: 13 }}>{err}</p>}

        <div style={{ display: 'flex', gap: 8, marginBottom: 12, flexWrap: 'wrap' }}>
          {QUICK_PROMPTS.map((s) => (
            <button key={s} type="button" className="sf-btn" style={{ fontSize: 12, padding: '6px 12px' }} onClick={() => void sendText(s)} disabled={busy || signedIn !== true}>
              {s}
            </button>
          ))}
        </div>

        <div style={{ display: 'flex', gap: 8 }}>
          <input
            className="sf-input"
            placeholder={signedIn === true ? 'Ask how to use any section, verify a CVE online, or trigger automation…' : 'Sign in to run automation & queries'}
            value={input}
            onChange={(e) => setInput(e.target.value)}
            onKeyDown={(e) => e.key === 'Enter' && void sendText(input)}
            style={{ flex: 1 }}
          />
          <button
            type="button"
            className="sf-btn sf-btn-accent"
            onClick={() => void sendText(input)}
            disabled={busy || signedIn !== true}
            title={signedIn === false ? 'Sign in to chat & automate' : undefined}
          >
            Run
          </button>
        </div>
      </motion.section>

      <CveVerifyPanel
        defaultCve="CVE-2020-11896"
        title="COPILOT LIVE INTERNET CVE & ZERO-DAY CHECK"
      />
    </div>
  );
}
