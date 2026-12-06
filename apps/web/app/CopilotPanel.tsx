'use client';
import { useEffect, useState } from 'react';
import { motion } from 'framer-motion';
import { apiFetch, getAccess } from './lib/auth';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';
import { AttestField, SessionChip } from './components/Gate';
import { Badge, glassGlow } from './components/ui';
import { BrandMark } from './components/BrandLogo';
import { sfxComplete, sfxDeny, sfxSelect } from './audio/sfx';
import { triggerHaptic } from './lib/xrControls';

type PlaybookId = 'full-device-sweep' | 'boot-and-fuzz-twin' | 'audit-endpoints' | 'triage-and-verify';
type AutoStep = { id: string; title: string; status: 'done' | 'skipped' | 'warn'; detail: string; href?: string };

type Msg = {
  role: 'you' | 'copilot';
  text: string;
  cites?: { server: string; tool: string }[];
  options?: { label: string; message: string }[];
  suggestedPlaybook?: PlaybookId;
  steps?: AutoStep[];
  sessionId?: string;
};

const WELCOME_MSG: Msg = {
  role: 'copilot',
  text: 'Autonomous Security Copilot online. Ask questions grounded in live MCP engines, or execute full multi-step pipelines (firmware scan → Digital Twin boot & fuzzing → endpoint posture → SIEM/Watchdog verification).',
};

const PLAYBOOKS: { id: PlaybookId; title: string; desc: string; requiresAttest: boolean }[] = [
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
  'automate full device security sweep',
  'check SIEM alerts & chain health',
  'top EPSS prioritized risks',
  'show attack paths',
  'trace taint to sinks',
  'run a fuzz campaign',
];

export default function CopilotPanel() {
  const reduced = useSafeReducedMotion();
  const [signedIn, setSignedIn] = useState<boolean | null>(null);
  const [att, setAtt] = useState('');
  const [input, setInput] = useState('');
  const [msgs, setMsgs] = useState<Msg[]>([WELCOME_MSG]);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState('');

  useEffect(() => {
    setAtt(localStorage.getItem('sf_att') ?? '');
    void getAccess().then((t) => setSignedIn(!!t));
  }, []);

  const runAutomation = async (playbook: PlaybookId) => {
    if (busy) return;
    setBusy(true);
    setErr('');
    sfxSelect();
    triggerHaptic('select');
    const label = PLAYBOOKS.find((p) => p.id === playbook)?.title ?? playbook;
    setMsgs((m) => [...m, { role: 'you', text: `Execute automation playbook: ${label}` }]);

    try {
      const attId = att.trim() || localStorage.getItem('sf_att') || '';
      const r = await apiFetch('/v1/copilot/automate', {
        method: 'POST',
        headers: attId ? { 'x-attestation-id': attId } : {},
        body: JSON.stringify({ playbook, ...(attId ? { attestationId: attId } : {}) }),
      });
      const j = (await r.json().catch(() => ({}))) as {
        error?: string;
        summary?: string;
        steps?: AutoStep[];
        citations?: { server: string; tool: string }[];
        sessionId?: string;
      };
      if (r.status === 401) {
        setSignedIn(false);
        setMsgs((m) => [...m, { role: 'copilot', text: 'Sign in at /login before executing automation playbooks.' }]);
        return;
      }
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (j.sessionId) localStorage.setItem('sf_last_session', j.sessionId);
      setMsgs((m) => [
        ...m,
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
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const sendText = async (q: string) => {
    if (!q.trim() || busy) return;
    setBusy(true);
    setErr('');
    setInput('');
    sfxSelect();
    triggerHaptic('tap');
    setMsgs((m) => [...m, { role: 'you', text: q }]);
    try {
      const r = await apiFetch('/v1/copilot/chat', { method: 'POST', body: JSON.stringify({ message: q }) });
      const j = await r.json().catch(() => ({}));
      if (r.status === 401) {
        setSignedIn(false);
        setMsgs((m) => [...m, { role: 'copilot', text: 'That needs a signed-in session — sign in at /login, then ask again.' }]);
        return;
      }
      if (!r.ok) throw new Error((j as { error?: string }).error ?? `HTTP ${r.status}`);
      setSignedIn(true);
      const jj = j as {
        reply: string;
        citations?: { server: string; tool: string }[];
        clarify?: { label: string; message: string }[];
        suggestedPlaybook?: PlaybookId;
      };
      setMsgs((m) => [
        ...m,
        {
          role: 'copilot',
          text: jj.reply,
          cites: jj.citations,
          options: jj.clarify,
          suggestedPlaybook: jj.suggestedPlaybook,
        },
      ]);
      sfxComplete();
      triggerHaptic('success');
    } catch (e) {
      sfxDeny();
      setErr((e as Error).message);
    } finally {
      setBusy(false);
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
    URL.revokeObjectURL(url);
  };

  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 16, marginTop: 22, maxWidth: 1020 }}>
      {/* Autonomous Playbook Dock */}
      <motion.section initial={false} animate={{ opacity: 1 }} className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 18, padding: 18 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
          <BrandMark size={24} />
          <strong style={{ color: '#22d3ee', fontSize: 12.5, letterSpacing: 1.8 }}>AUTONOMOUS WORKFLOW ENGINE</strong>
          <SessionChip signedIn={signedIn} cta="Sign in to automate" />
          <AttestField att={att} onChange={setAtt} />
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10 }}>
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
                fontSize: 14,
                lineHeight: 1.6,
              }}
            >
              {m.role === 'copilot' && (
                <div style={{ fontSize: 10.5, letterSpacing: 2, color: '#22d3ee', marginBottom: 6 }}>COPILOT · MCP + ORCHESTRATOR</div>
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
            placeholder={signedIn === true ? 'e.g. automate full device security sweep, audit endpoints, or ask EPSS…' : 'Sign in to run automation & queries'}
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
    </div>
  );
}
