'use client';
import { startTransition, useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { HELP_GUIDES, getHelpGuideForPath, type SectionHelpEntry } from '../lib/helpGuides';
import { Badge } from './ui';

export type HelpDrawerProps = {
  open: boolean;
  onClose: () => void;
};

export default function HelpDrawer({ open, onClose }: HelpDrawerProps) {
  const pathname = usePathname();
  const router = useRouter();
  const currentGuide = useMemo(() => getHelpGuideForPath(pathname), [pathname]);
  const [selectedPath, setSelectedPath] = useState<string>(currentGuide.path);
  const [query, setQuery] = useState('');

  const dialogRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    setSelectedPath(currentGuide.path);
  }, [currentGuide.path]);

  useEffect(() => {
    if (!open) return;
    prevFocusRef.current = document.activeElement as HTMLElement | null;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const focusTimer = window.setTimeout(() => {
      searchRef.current?.focus();
    }, 10);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', onKeyDown);
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prevOverflow;
      const opener = prevFocusRef.current;
      if (opener && typeof opener.focus === 'function') {
        opener.focus();
      }
    };
  }, [open, onClose]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return HELP_GUIDES;
    return HELP_GUIDES.filter(
      (g) =>
        g.title.toLowerCase().includes(q) ||
        g.path.toLowerCase().includes(q) ||
        g.badge.toLowerCase().includes(q) ||
        g.purpose.toLowerCase().includes(q),
    );
  }, [query]);

  const activeEntry: SectionHelpEntry = useMemo(
    () => HELP_GUIDES.find((g) => g.path === selectedPath) ?? currentGuide,
    [selectedPath, currentGuide],
  );

  if (!open) return null;

  return (
    <div
      className="sf-help-backdrop"
      role="presentation"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="sf-help-drawer sf-glass"
        role="dialog"
        aria-modal="true"
        aria-labelledby="sf-help-drawer-title"
      >
        <div className="sf-help-head">
          <div>
            <p className="sf-eyebrow" style={{ marginBottom: 6 }}>
              INTERACTIVE WORKSPACE GUIDE · {HELP_GUIDES.length} MODULES
            </p>
            <h2 id="sf-help-drawer-title" style={{ margin: 0, fontSize: 19, color: '#f8fafc' }}>
              Operator Help &amp; Process Navigator
            </h2>
          </div>
          <button
            type="button"
            className="sf-btn"
            onClick={onClose}
            aria-label="Close Interactive Help"
            style={{ minHeight: 36, padding: '6px 12px', fontSize: 12 }}
          >
            Close ✕
          </button>
        </div>

        <div className="sf-help-search-row">
          <label htmlFor="sf-help-search" className="sf-sr-only">
            Search workspace sections
          </label>
          <input
            ref={searchRef}
            id="sf-help-search"
            type="search"
            className="sf-input"
            placeholder="Search sections (e.g. intake, radar, load balancer, copilot)…"
            value={query}
            onChange={(e) => {
              const val = e.target.value;
              startTransition(() => setQuery(val));
            }}
            style={{ width: '100%' }}
          />
        </div>

        <div className="sf-help-body">
          <nav aria-label="Workspace section guides" className="sf-help-index">
            {filtered.length === 0 ? (
              <div role="status" style={{ padding: 12, fontSize: 12.5, color: '#94a3b8' }}>
                No sections match &ldquo;{query}&rdquo;.
              </div>
            ) : (
              filtered.map((entry) => {
                const isSelected = entry.path === activeEntry.path;
                const isCurrent = entry.path === currentGuide.path;
                return (
                  <button
                    key={entry.path}
                    type="button"
                    onClick={() => setSelectedPath(entry.path)}
                    aria-current={isSelected ? 'true' : undefined}
                    className={`sf-help-nav-item${isSelected ? ' active' : ''}`}
                  >
                    <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 6 }}>
                      <strong style={{ fontSize: 12.5, color: isSelected ? '#67e8f9' : '#e2e8f0' }}>
                        {entry.title}
                      </strong>
                      <span className="sf-help-badge">
                        {isCurrent ? 'CURRENT' : entry.badge}
                      </span>
                    </div>
                    <span style={{ fontSize: 11, fontFamily: 'var(--font-mono), monospace', color: '#94a3b8' }}>
                      {entry.path}
                    </span>
                  </button>
                );
              })
            )}
          </nav>

          <article className="sf-help-detail" aria-live="polite">
            <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap', marginBottom: 8 }}>
              <Badge tone="cyan">{activeEntry.badge}</Badge>
              {activeEntry.path === currentGuide.path && (
                <Badge tone="green">CURRENT PAGE</Badge>
              )}
              <code style={{ fontSize: 11.5, color: '#7dd3fc' }}>{activeEntry.path}</code>
            </div>

            <h3 style={{ margin: '0 0 8px', fontSize: 17, color: '#f8fafc' }}>{activeEntry.title}</h3>
            <p style={{ margin: '0 0 14px', fontSize: 13, color: '#cbd5e1', lineHeight: 1.6 }}>
              {activeEntry.purpose}
            </p>

            <h4 style={{ margin: '0 0 8px', fontSize: 11.5, letterSpacing: '0.08em', color: '#67e8f9' }}>
              EFFICIENT WORKFLOW
            </h4>
            <ol style={{ margin: '0 0 14px', paddingLeft: 18, display: 'flex', flexDirection: 'column', gap: 6 }}>
              {activeEntry.efficientWorkflow.map((step) => (
                <li key={step} style={{ fontSize: 12.5, color: '#e2e8f0', lineHeight: 1.5 }}>
                  {step}
                </li>
              ))}
            </ol>

            <div className="sf-hw-card" style={{ marginBottom: 10 }}>
              <div style={{ fontSize: 11, fontWeight: 700, color: '#a5f3fc', letterSpacing: '0.05em' }}>
                KEY INPUTS
              </div>
              <div style={{ fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.5 }}>{activeEntry.keyInputs}</div>
            </div>

            <div className="sf-hw-card">
              <div style={{ fontSize: 11, fontWeight: 700, color: '#d8b4fe', letterSpacing: '0.05em' }}>
                OUTPUTS &amp; NEXT STEP
              </div>
              <div style={{ fontSize: 12.5, color: '#cbd5e1', lineHeight: 1.5 }}>
                {activeEntry.outputsAndNextStep}
              </div>
            </div>

            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', marginTop: 14 }}>
              {activeEntry.path !== pathname && (
                <a
                  href={activeEntry.path}
                  className="sf-btn"
                  onClick={onClose}
                  style={{ minHeight: 36, fontSize: 12.5 }}
                >
                  Open {activeEntry.title} →
                </a>
              )}
              <button
                type="button"
                className="sf-btn sf-btn-accent"
                style={{ minHeight: 36, fontSize: 12.5 }}
                onClick={() => {
                  onClose();
                  router.push('/copilot');
                }}
              >
                Jump to Copilot for Guided Automation →
              </button>
            </div>
          </article>
        </div>
      </div>
    </div>
  );
}
