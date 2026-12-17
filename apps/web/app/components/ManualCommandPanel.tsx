'use client';
import { useState } from 'react';
import { MODULE_GUIDES, type CommandEntry } from '../lib/manualCommands';
import { sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';

export default function ManualCommandPanel({
  moduleKey,
  commandsOverride,
  compact = false,
}: {
  moduleKey: keyof typeof MODULE_GUIDES;
  commandsOverride?: CommandEntry[];
  compact?: boolean;
}) {
  const guide = MODULE_GUIDES[moduleKey];
  const commands = commandsOverride ?? guide?.commands ?? [];
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [open, setOpen] = useState(!compact);

  if (commands.length === 0) return null;

  const copyCmd = async (id: string, text: string) => {
    triggerHaptic('tap');
    sfxSelect();
    try {
      await navigator.clipboard.writeText(text);
      setCopiedId(id);
      window.setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 1800);
    } catch {
      /* clipboard permission denied */
    }
  };

  return (
    <section
      aria-label="Manual CLI and API commands"
      className="sf-glass sf-no-print"
      style={{
        borderRadius: 14,
        padding: compact ? '12px 15px' : '16px 18px',
        marginTop: 16,
        borderColor: 'rgba(148, 163, 184, 0.2)',
      }}
    >
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 12, flexWrap: 'wrap' }}>
        <div>
          <div style={{ fontSize: 10.5, letterSpacing: 1.4, color: '#38bdf8', fontWeight: 700, fontFamily: 'var(--font-mono), monospace' }}>
            MANUAL CLI &amp; API COMMANDS
          </div>
          <div style={{ fontSize: 13.5, fontWeight: 700, color: '#f8fafc', marginTop: 2 }}>
            Run &amp; verify {guide?.title ?? moduleKey} directly from your terminal
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
          {guide && (
            <a href={guide.guideHref} className="sf-btn" style={{ padding: '5px 11px', fontSize: 11.5, minHeight: 30 }}>
              Architecture &amp; Playbook Guide →
            </a>
          )}
          <button
            type="button"
            className="sf-btn"
            aria-expanded={open}
            style={{ padding: '5px 11px', fontSize: 11.5, minHeight: 30 }}
            onClick={() => {
              triggerHaptic('tap');
              setOpen((v) => !v);
            }}
          >
            {open ? 'Hide Commands' : `Show ${commands.length} Command(s)`}
          </button>
        </div>
      </div>

      {open && (
        <div style={{ display: 'grid', gap: 12, marginTop: 14 }}>
          {commands.map((cmd) => (
            <div
              key={cmd.id}
              style={{
                background: 'rgba(2, 6, 23, 0.72)',
                border: '1px solid rgba(51, 65, 85, 0.7)',
                borderRadius: 10,
                padding: '12px 14px',
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 6 }}>
                <span
                  style={{
                    fontSize: 10,
                    fontWeight: 700,
                    letterSpacing: 1,
                    padding: '2px 7px',
                    borderRadius: 5,
                    background: 'rgba(56, 189, 248, 0.14)',
                    color: '#7dd3fc',
                    fontFamily: 'var(--font-mono), monospace',
                  }}
                >
                  {cmd.channel}
                </span>
                <strong style={{ fontSize: 13, color: '#f1f5f9' }}>{cmd.label}</strong>
                <button
                  type="button"
                  className="sf-btn"
                  style={{ marginLeft: 'auto', padding: '4px 10px', fontSize: 11, minHeight: 26 }}
                  onClick={() => void copyCmd(cmd.id, cmd.command)}
                >
                  {copiedId === cmd.id ? 'Copied' : 'Copy Command'}
                </button>
              </div>
              <p style={{ margin: '0 0 8px', fontSize: 12.5, color: '#94a3b8', lineHeight: 1.5 }}>{cmd.summary}</p>
              <pre
                style={{
                  margin: 0,
                  padding: '10px 12px',
                  borderRadius: 8,
                  background: 'rgba(15, 23, 42, 0.9)',
                  border: '1px solid rgba(51, 65, 85, 0.55)',
                  color: '#e2e8f0',
                  fontSize: 11.5,
                  lineHeight: 1.55,
                  overflowX: 'auto',
                  fontFamily: 'var(--font-mono), ui-monospace, monospace',
                }}
              >
                <code>{cmd.command}</code>
              </pre>
              <div style={{ marginTop: 7, fontSize: 11.5, color: '#86efac' }}>
                <strong style={{ color: '#4ade80' }}>Expected:</strong> {cmd.expectedOutcome}
              </div>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
