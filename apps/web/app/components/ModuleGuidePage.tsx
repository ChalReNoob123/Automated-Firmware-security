'use client';
import { useState } from 'react';
import { PageHeader } from '../motionKit';
import ManualCommandPanel from './ManualCommandPanel';
import { Badge, Card } from './ui';
import { MODULE_GUIDES, MODULE_GUIDE_LIST } from '../lib/manualCommands';
import { SCENARIOS } from '../attacks/scenarios';
import { sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';

export default function ModuleGuidePage({ moduleKey }: { moduleKey: keyof typeof MODULE_GUIDES }) {
  const guide = MODULE_GUIDES[moduleKey];
  const [selectedStageIdx, setSelectedStageIdx] = useState(0);
  const [selectedScenarioIdx, setSelectedScenarioIdx] = useState(0);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  if (!guide) return null;
  const activeStage = guide.stages[selectedStageIdx] ?? guide.stages[0];
  const activeScenario = SCENARIOS[selectedScenarioIdx] ?? SCENARIOS[0];

  const buildScenarioCurl = (scId: string) =>
    `# Run Scenario "${scId}" via Attested Zero-Day Deep Hunt / Emulator Boundary Fuzzer\n` +
    `curl -sS -X POST "http://127.0.0.1:4001/v1/ops/zero-day/hunt" \\\n` +
    `  -H "Authorization: Bearer $SF_TOKEN" \\\n` +
    `  -H "x-attestation-id: $SF_ATTESTATION" \\\n` +
    `  -H "Content-Type: application/json" \\\n` +
    `  -d '{"deviceId":"'"$DEVICE_ID"'","probeText":"scenario:${scId}"}' | jq .`;

  const copyText = async (id: string, text: string) => {
    triggerHaptic('tap');
    sfxSelect();
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      /* ignore clipboard error */
    }
  };

  return (
    <main className="sf-page" style={{ maxWidth: 1180 }}>
      <PageHeader eyebrow={`SENTINELFORGE v3 · ${guide.moduleTag}`} title={guide.title} sub={guide.headline} />
      <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 16 }}>
        <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
          <a href={guide.primaryHref} className="sf-btn sf-btn-accent">
            {guide.primaryLabel} →
          </a>
          <a href="/" className="sf-btn">
            Forge Overview
          </a>
        </div>
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }} aria-label="Switch module guide">
          {MODULE_GUIDE_LIST.map((m) => (
            <a
              key={m.slug}
              href={m.guideHref}
              className={m.slug === guide.slug ? 'sf-btn sf-btn-accent' : 'sf-btn'}
              style={{ padding: '4px 10px', fontSize: 11, minHeight: 28 }}
            >
              {m.slug.toUpperCase()}
            </a>
          ))}
        </div>
      </div>

      <Card style={{ marginTop: 0 }}>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
          <Badge tone="cyan">{guide.moduleTag}</Badge>
          <span style={{ fontSize: 12, color: '#94a3b8' }}>Interactive Architecture &amp; Operator Runbook</span>
        </div>
        <p style={{ margin: '0 0 18px', fontSize: 14.5, color: '#cbd5e1', lineHeight: 1.65, maxWidth: '72ch' }}>
          {guide.description}
        </p>

        {/* Interactive Pipeline Walkthrough */}
        <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.2, color: '#7dd3fc', marginBottom: 8, fontFamily: 'var(--font-mono), monospace' }}>
          INTERACTIVE EXECUTION PIPELINE (CLICK ANY STAGE)
        </div>
        <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(210px, 1fr))', gap: 10 }}>
          {guide.stages.map((st, idx) => {
            const on = idx === selectedStageIdx;
            return (
              <button
                key={st.step}
                type="button"
                onClick={() => {
                  triggerHaptic('tap');
                  setSelectedStageIdx(idx);
                }}
                style={{
                  textAlign: 'left',
                  padding: '12px 14px',
                  borderRadius: 12,
                  cursor: 'pointer',
                  background: on ? 'rgba(56, 189, 248, 0.12)' : 'rgba(15, 23, 42, 0.5)',
                  border: on ? '1px solid rgba(56, 189, 248, 0.55)' : '1px solid rgba(51, 65, 85, 0.65)',
                  color: '#f8fafc',
                }}
              >
                <div style={{ fontSize: 11, fontFamily: 'var(--font-mono), monospace', color: '#38bdf8', fontWeight: 700 }}>
                  STAGE {st.step}
                </div>
                <div style={{ fontSize: 13.5, fontWeight: 700, marginTop: 4 }}>{st.title}</div>
                <div style={{ fontSize: 11.5, color: '#94a3b8', marginTop: 4 }}>Output: {st.artifact}</div>
              </button>
            );
          })}
        </div>

        {activeStage && (
          <div
            style={{
              marginTop: 12,
              padding: '12px 14px',
              borderRadius: 10,
              background: 'rgba(2, 6, 23, 0.65)',
              border: '1px solid rgba(56, 189, 248, 0.25)',
            }}
          >
            <div style={{ fontSize: 12, fontWeight: 700, color: '#7dd3fc' }}>
              Stage {activeStage.step}: {activeStage.title}
            </div>
            <p style={{ margin: '4px 0 0', fontSize: 13, color: '#cbd5e1', lineHeight: 1.55 }}>{activeStage.detail}</p>
          </div>
        )}

        {/* Verification Checklist */}
        <div style={{ marginTop: 18 }}>
          <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.2, color: '#6ee7b7', marginBottom: 8, fontFamily: 'var(--font-mono), monospace' }}>
            OPERATOR VERIFICATION CHECKLIST
          </div>
          <ul style={{ margin: 0, paddingLeft: 18, color: '#cbd5e1', fontSize: 13, lineHeight: 1.65 }}>
            {guide.verificationChecklist.map((item) => (
              <li key={item}>{item}</li>
            ))}
          </ul>
        </div>
      </Card>

      {/* Attack Playbooks Interactive Encyclopedia when viewing /attacks/playbooks */}
      {moduleKey === 'attacks' && (
        <Card style={{ marginTop: 16 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', marginBottom: 12 }}>
            <div>
              <div style={{ fontSize: 11, fontWeight: 700, letterSpacing: 1.2, color: '#fda4af', fontFamily: 'var(--font-mono), monospace' }}>
                INTERACTIVE SCENARIO ENCYCLOPEDIA ({SCENARIOS.length} PLAYBOOKS)
              </div>
              <h2 style={{ margin: '3px 0 0', fontSize: 17, color: '#f8fafc' }}>
                Select an attack scenario to inspect mechanics, terminal steps &amp; manual verification commands
              </h2>
            </div>
            <a href="/attacks" className="sf-btn sf-btn-accent" style={{ marginLeft: 'auto' }}>
              Execute in Attack Terminal →
            </a>
          </div>

          <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(260px, 1fr))', gap: 14 }}>
            <div style={{ display: 'grid', gap: 6 }}>
              {SCENARIOS.map((sc, idx) => {
                const active = idx === selectedScenarioIdx;
                return (
                  <button
                    key={sc.id}
                    type="button"
                    onClick={() => {
                      triggerHaptic('tap');
                      setSelectedScenarioIdx(idx);
                    }}
                    style={{
                      textAlign: 'left',
                      padding: '10px 12px',
                      borderRadius: 10,
                      cursor: 'pointer',
                      background: active ? 'rgba(244, 63, 94, 0.12)' : 'rgba(15, 23, 42, 0.48)',
                      border: active ? '1px solid rgba(244, 63, 94, 0.5)' : '1px solid rgba(51, 65, 85, 0.6)',
                      color: '#f8fafc',
                    }}
                  >
                    <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginBottom: 3 }}>
                      <Badge tone={sc.severity === 'critical' ? 'rose' : sc.severity === 'high' ? 'amber' : 'gray'}>
                        {sc.severity.toUpperCase()}
                      </Badge>
                      <span style={{ fontSize: 11, color: '#7dd3fc', fontFamily: 'var(--font-mono), monospace' }}>
                        {sc.cwe} · CVSS {sc.cvss}
                      </span>
                    </div>
                    <div style={{ fontSize: 13, fontWeight: 700 }}>{sc.name}</div>
                  </button>
                );
              })}
            </div>

            <div
              style={{
                background: 'rgba(2, 6, 23, 0.68)',
                border: '1px solid rgba(51, 65, 85, 0.75)',
                borderRadius: 12,
                padding: '14px 16px',
              }}
            >
              <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center', marginBottom: 8 }}>
                <Badge tone={activeScenario.severity === 'critical' ? 'rose' : 'amber'}>
                  {activeScenario.severity.toUpperCase()} · CVSS {activeScenario.cvss}
                </Badge>
                <Badge tone="violet">{activeScenario.cwe}</Badge>
                <Badge tone="cyan">{activeScenario.cvePrecedent}</Badge>
                <Badge tone="gray">{activeScenario.arch}</Badge>
              </div>
              <h3 style={{ margin: '0 0 6px', fontSize: 16, color: '#f8fafc' }}>{activeScenario.name}</h3>
              <p style={{ margin: '0 0 12px', fontSize: 13, color: '#cbd5e1', lineHeight: 1.6 }}>{activeScenario.description}</p>

              <div style={{ fontSize: 11, fontWeight: 700, color: '#7dd3fc', letterSpacing: 1, marginBottom: 6 }}>
                EXECUTION SEQUENCE ({activeScenario.fixtureTarget})
              </div>
              <ol style={{ margin: '0 0 12px', paddingLeft: 18, fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.55 }}>
                {activeScenario.terminalFrames.slice(0, 6).map((f, i) => (
                  <li key={i} style={{ fontFamily: f.kind === 'cmd' ? 'var(--font-mono), monospace' : 'inherit' }}>
                    {f.text}
                  </li>
                ))}
              </ol>

              <div style={{ display: 'flex', alignItems: 'center', gap: 8, marginBottom: 6 }}>
                <span style={{ fontSize: 11, fontWeight: 700, color: '#6ee7b7', letterSpacing: 1 }}>MANUAL API CHECK</span>
                <button
                  type="button"
                  className="sf-btn"
                  style={{ marginLeft: 'auto', padding: '3px 9px', fontSize: 11, minHeight: 26 }}
                  onClick={() => void copyText(activeScenario.id, buildScenarioCurl(activeScenario.id))}
                >
                  {copiedId === activeScenario.id ? 'Copied' : 'Copy Command'}
                </button>
              </div>
              <pre
                style={{
                  margin: '0 0 12px',
                  padding: '9px 11px',
                  borderRadius: 8,
                  background: 'rgba(15, 23, 42, 0.9)',
                  fontSize: 11.5,
                  color: '#e2e8f0',
                  overflowX: 'auto',
                  fontFamily: 'var(--font-mono), monospace',
                }}
              >
                <code>{buildScenarioCurl(activeScenario.id)}</code>
              </pre>

              <div style={{ fontSize: 11, fontWeight: 700, color: '#6ee7b7', letterSpacing: 1, marginBottom: 4 }}>
                HARDENING &amp; REMEDIATION
              </div>
              <ul style={{ margin: 0, paddingLeft: 18, fontSize: 12.5, color: '#a7f3d0', lineHeight: 1.55 }}>
                {activeScenario.remediationSteps.map((r) => (
                  <li key={r}>{r}</li>
                ))}
              </ul>
            </div>
          </div>
        </Card>
      )}

      <ManualCommandPanel moduleKey={moduleKey} />
    </main>
  );
}
