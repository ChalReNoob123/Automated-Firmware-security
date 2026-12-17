'use client';
import { useEffect, useId, useState, type KeyboardEvent, type ReactNode } from 'react';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';

export type WorkspaceSubPage = {
  id: string;
  label: string;
  badge?: string | number;
  summary?: string;
  render: () => ReactNode;
};

export default function MultiPageWorkspace({
  pages,
  defaultPage,
  queryParam = 'view',
  printAll = false,
  label = 'Workspace sub-pages',
}: {
  pages: WorkspaceSubPage[];
  defaultPage?: string;
  queryParam?: string;
  printAll?: boolean;
  label?: string;
}) {
  const reduced = useSafeReducedMotion();
  const baseId = useId();
  const fallbackId = defaultPage && pages.some((p) => p.id === defaultPage) ? defaultPage : pages[0]?.id ?? '';
  const [activeId, setActiveId] = useState<string>(fallbackId);
  const [showAll, setShowAll] = useState(false);

  useEffect(() => {
    try {
      const qs = new URLSearchParams(window.location.search);
      const fromUrl = qs.get(queryParam);
      if (fromUrl && pages.some((p) => p.id === fromUrl)) {
        setActiveId(fromUrl);
      }
    } catch {
      /* ignore URL read issues */
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryParam]);

  const selectPage = (id: string) => {
    if (!pages.some((p) => p.id === id)) return;
    triggerHaptic('tap');
    sfxSelect();
    setActiveId(id);
    setShowAll(false);
    try {
      const url = new URL(window.location.href);
      url.searchParams.set(queryParam, id);
      window.history.replaceState({}, '', url.toString());
    } catch {
      /* ignore history issues */
    }
  };

  const activeIdx = Math.max(0, pages.findIndex((p) => p.id === activeId));
  const current = pages[activeIdx] ?? pages[0];

  const onTabKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'ArrowRight') {
      e.preventDefault();
      selectPage(pages[(activeIdx + 1) % pages.length].id);
    } else if (e.key === 'ArrowLeft') {
      e.preventDefault();
      selectPage(pages[(activeIdx - 1 + pages.length) % pages.length].id);
    }
  };

  if (pages.length === 0) return null;

  return (
    <div className="sf-mp-root">
      {/* Sub-Page Switcher Bar */}
      <div className="sf-mp-bar sf-no-print">
        <div
          role="tablist"
          aria-label={label}
          className="sf-mp-tabs"
          onKeyDown={onTabKeyDown}
        >
          {pages.map((p, idx) => {
            const selected = !showAll && p.id === current?.id;
            return (
              <button
                key={p.id}
                id={`${baseId}-tab-${p.id}`}
                type="button"
                role="tab"
                aria-selected={selected}
                aria-controls={`${baseId}-panel-${p.id}`}
                tabIndex={selected || showAll ? 0 : -1}
                className={selected ? 'sf-mp-tab active' : 'sf-mp-tab'}
                onClick={() => selectPage(p.id)}
              >
                <span className="sf-mp-num">{String(idx + 1).padStart(2, '0')}</span>
                <span>{p.label}</span>
                {p.badge !== undefined && p.badge !== '' && (
                  <span className="sf-mp-badge">{p.badge}</span>
                )}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          className={showAll ? 'sf-mp-all active' : 'sf-mp-all'}
          aria-pressed={showAll}
          onClick={() => {
            triggerHaptic('tap');
            setShowAll((v) => !v);
          }}
        >
          {showAll ? 'Single Page View' : `All Pages (${pages.length})`}
        </button>
      </div>

      {/* Focused Active Sub-Page or All-Pages Stack */}
      {showAll ? (
        <div className="sf-mp-stack">
          {pages.map((p, idx) => (
            <section
              key={p.id}
              id={`${baseId}-panel-${p.id}`}
              aria-labelledby={`${baseId}-tab-${p.id}`}
              className="sf-mp-section"
            >
              <div className="sf-mp-section-head">
                <span className="sf-mp-num">{String(idx + 1).padStart(2, '0')}</span>
                <strong>{p.label}</strong>
                {p.summary && <span className="sf-mp-summary">{p.summary}</span>}
              </div>
              {p.render()}
            </section>
          ))}
        </div>
      ) : (
        current && (
          <motion.section
            key={current.id}
            id={`${baseId}-panel-${current.id}`}
            role="tabpanel"
            aria-labelledby={`${baseId}-tab-${current.id}`}
            initial={reduced ? false : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: reduced ? 0 : 0.22, ease: [0.22, 1, 0.36, 1] }}
            className={printAll && !showAll ? 'sf-no-print' : undefined}
          >
            {current.summary && (
              <div className="sf-mp-context-bar">
                <span className="sf-mp-num">
                  Page {activeIdx + 1} of {pages.length}
                </span>
                <span>{current.summary}</span>
              </div>
            )}
            {current.render()}
          </motion.section>
        )
      )}

      {/* Previous / Next Sub-Page Stepper Footer */}
      {!showAll && pages.length > 1 && (
        <nav aria-label="Sub-page stepper" className="sf-mp-pager sf-no-print">
          <button
            type="button"
            className="sf-btn"
            style={{ fontSize: 12, padding: '6px 12px' }}
            disabled={activeIdx === 0}
            onClick={() => activeIdx > 0 && selectPage(pages[activeIdx - 1].id)}
          >
            ← {activeIdx > 0 ? pages[activeIdx - 1].label : 'Start'}
          </button>
          <span style={{ fontSize: 11.5, color: '#64748b', fontFamily: 'var(--font-mono), monospace' }}>
            {activeIdx + 1} / {pages.length}
          </span>
          <button
            type="button"
            className="sf-btn sf-btn-accent"
            style={{ fontSize: 12, padding: '6px 12px' }}
            disabled={activeIdx >= pages.length - 1}
            onClick={() => activeIdx < pages.length - 1 && selectPage(pages[activeIdx + 1].id)}
          >
            {activeIdx < pages.length - 1 ? pages[activeIdx + 1].label : 'End'} →
          </button>
        </nav>
      )}

      {/* Print-All Mirror for A4 PDF exports when in Single-Page mode */}
      {printAll && !showAll && (
        <div className="sf-print-all-pages" aria-hidden="true">
          {pages.map((p) => (
            <div key={`print-${p.id}`} className="sf-print-section">
              {p.render()}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
