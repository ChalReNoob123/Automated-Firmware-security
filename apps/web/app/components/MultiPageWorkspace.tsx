'use client';
import { memo, useCallback, useEffect, useId, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { flushSync } from 'react-dom';
import { motion } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';
import RenderBoundary from './RenderBoundary';
import { HydrationBoundary } from './HydrationBoundary';

export type WorkspaceSubPageTone = 'cyan' | 'violet' | 'rose' | 'green' | 'amber' | 'neutral';

export type WorkspaceSubPageKpi = {
  label: string;
  value: string | number;
  tone?: Exclude<WorkspaceSubPageTone, 'neutral'>;
};

export type WorkspaceSubPage = {
  id: string;
  label: string;
  badge?: string | number;
  tone?: WorkspaceSubPageTone;
  category?: string;
  summary?: string;
  kpis?: WorkspaceSubPageKpi[];
  render: () => ReactNode;
};

const TONE_COLOR: Record<WorkspaceSubPageTone, string> = {
  cyan: '#22d3ee',
  violet: '#a855f7',
  rose: '#fb7185',
  green: '#34d399',
  amber: '#fbbf24',
  neutral: '#64748b',
};

function MultiPageWorkspace({
  pages,
  defaultPage,
  activePage,
  onPageChange,
  queryParam = 'view',
  printAll = false,
  label = 'Workspace sub-pages',
  defaultLayout = 'topbar',
  enableFilter,
}: {
  pages: WorkspaceSubPage[];
  defaultPage?: string;
  activePage?: string;
  onPageChange?: (id: string) => void;
  queryParam?: string;
  printAll?: boolean;
  label?: string;
  defaultLayout?: 'topbar' | 'sidebar';
  enableFilter?: boolean;
}) {
  const reduced = useSafeReducedMotion();
  const baseId = useId();
  const filterId = useId();
  const tabRefs = useRef<Record<string, HTMLButtonElement | null>>({});

  const fallbackId = useMemo(
    () => (defaultPage && pages.some((p) => p.id === defaultPage) ? defaultPage : pages[0]?.id ?? ''),
    [defaultPage, pages],
  );
  const [internalId, setInternalId] = useState<string>(fallbackId);
  const activeId = activePage !== undefined && pages.some((p) => p.id === activePage) ? activePage : internalId;
  const [viewMode, setViewMode] = useState<'single' | 'all' | 'index'>('single');
  const showAll = viewMode === 'all';
  const showIndex = viewMode === 'index';
  const [layout, setLayout] = useState<'topbar' | 'sidebar'>(defaultLayout);
  const [filterText, setFilterText] = useState('');
  const [copiedLink, setCopiedLink] = useState(false);
  // The print-all mirror duplicates every page's React tree. Mount it ONLY while
  // the browser is actually printing/exporting PDF instead of keeping a hidden
  // always-rendered copy alive alongside the active page.
  const [printing, setPrinting] = useState(false);

  const pageIdsKey = useMemo(() => pages.map((p) => p.id).join('|'), [pages]);

  useEffect(() => {
    if (!printAll) return;
    const mq = typeof window.matchMedia === 'function' ? window.matchMedia('print') : null;
    const enterPrint = () => {
      flushSync(() => setPrinting(true));
    };
    const leavePrint = () => setPrinting(false);
    const onMediaChange = (e: MediaQueryListEvent) => {
      if (e.matches) enterPrint();
      else leavePrint();
    };
    window.addEventListener('beforeprint', enterPrint);
    window.addEventListener('afterprint', leavePrint);
    mq?.addEventListener?.('change', onMediaChange);
    return () => {
      window.removeEventListener('beforeprint', enterPrint);
      window.removeEventListener('afterprint', leavePrint);
      mq?.removeEventListener?.('change', onMediaChange);
    };
  }, [printAll]);

  // Restore saved layout preference client-side without touching SSR markup
  useEffect(() => {
    try {
      const saved = window.localStorage.getItem('sf_mp_layout_v1');
      if (defaultLayout === 'topbar' && (saved === 'topbar' || saved === 'sidebar')) {
        setLayout(saved);
      }
    } catch {
      /* ignore storage errors */
    }
  }, [defaultLayout]);

  // Synchronize initial ?view= query parameter and browser back/forward history
  useEffect(() => {
    const syncFromUrl = () => {
      try {
        const qs = new URLSearchParams(window.location.search);
        const fromUrl = qs.get(queryParam);
        if (fromUrl && pages.some((p) => p.id === fromUrl)) {
          setInternalId(fromUrl);
          onPageChange?.(fromUrl);
          setViewMode('single');
        }
      } catch {
        /* ignore URL read issues */
      }
    };
    syncFromUrl();
    window.addEventListener('popstate', syncFromUrl);
    return () => window.removeEventListener('popstate', syncFromUrl);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [queryParam, pageIdsKey]);

  const selectPage = useCallback(
    (id: string, focusTab = false) => {
      if (!pages.some((p) => p.id === id)) return;
      triggerHaptic('tap');
      sfxSelect();
      setInternalId(id);
      onPageChange?.(id);
      setViewMode('single');
      try {
        const url = new URL(window.location.href);
        url.searchParams.set(queryParam, id);
        window.history.replaceState({}, '', url.toString());
      } catch {
        /* ignore history issues */
      }
      if (focusTab) {
        window.requestAnimationFrame(() => {
          tabRefs.current[id]?.focus();
        });
      }
    },
    [onPageChange, pages, queryParam],
  );

  const showFilter = enableFilter ?? pages.length >= 4;
  const visiblePages = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    if (!q) return pages;
    return pages.filter(
      (p) =>
        p.label.toLowerCase().includes(q) ||
        (p.summary ?? '').toLowerCase().includes(q) ||
        (p.category ?? '').toLowerCase().includes(q),
    );
  }, [filterText, pages]);

  const activeIdx = Math.max(0, pages.findIndex((p) => p.id === activeId));
  const current = pages[activeIdx] ?? pages[0];

  useEffect(() => {
    const onShortcut = (e: globalThis.KeyboardEvent) => {
      if (e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey) return;
      const t = e.target as HTMLElement | null;
      if (t && (t.tagName === 'INPUT' || t.tagName === 'TEXTAREA' || t.tagName === 'SELECT' || t.isContentEditable)) return;
      if (pages.length < 2) return;
      if (e.key === ']') {
        e.preventDefault();
        selectPage(pages[(activeIdx + 1) % pages.length].id);
      } else if (e.key === '[') {
        e.preventDefault();
        selectPage(pages[(activeIdx - 1 + pages.length) % pages.length].id);
      }
    };
    window.addEventListener('keydown', onShortcut);
    return () => window.removeEventListener('keydown', onShortcut);
  }, [activeIdx, pages, selectPage]);

  const onTabKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    const pool = visiblePages.length > 0 ? visiblePages : pages;
    if (pool.length === 0) return;
    const poolIdx = Math.max(0, pool.findIndex((p) => p.id === current?.id));
    const vertical = layout === 'sidebar';
    if (e.key === 'ArrowRight' || (vertical && e.key === 'ArrowDown')) {
      e.preventDefault();
      selectPage(pool[(poolIdx + 1) % pool.length].id, true);
    } else if (e.key === 'ArrowLeft' || (vertical && e.key === 'ArrowUp')) {
      e.preventDefault();
      selectPage(pool[(poolIdx - 1 + pool.length) % pool.length].id, true);
    } else if (e.key === 'Home') {
      e.preventDefault();
      selectPage(pool[0].id, true);
    } else if (e.key === 'End') {
      e.preventDefault();
      selectPage(pool[pool.length - 1].id, true);
    }
  };

  const copyCurrentLink = () => {
    try {
      const url = new URL(window.location.href);
      if (current) url.searchParams.set(queryParam, current.id);
      if (navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(url.toString());
      }
      setCopiedLink(true);
      window.setTimeout(() => setCopiedLink(false), 1800);
    } catch {
      /* ignore clipboard availability */
    }
  };

  if (pages.length === 0) return null;

  const isSidebar = layout === 'sidebar' && viewMode === 'single';

  const toggleLayout = () => {
    triggerHaptic('tap');
    setLayout((prev) => {
      const next = prev === 'topbar' ? 'sidebar' : 'topbar';
      try {
        window.localStorage.setItem('sf_mp_layout_v1', next);
      } catch {
        /* ignore storage errors */
      }
      return next;
    });
  };

  return (
    <div className={isSidebar ? 'sf-mp-root sf-mp-layout-sidebar' : 'sf-mp-root'}>
      {/* Sub-Page Switcher & Directory Bar */}
      <div className={isSidebar ? 'sf-mp-bar sf-mp-bar-sidebar sf-no-print' : 'sf-mp-bar sf-no-print'}>
        {showFilter && (
          <div className="sf-mp-filter-wrap">
            <label htmlFor={filterId} style={{ position: 'absolute', width: 1, height: 1, overflow: 'hidden', clip: 'rect(0 0 0 0)' }}>
              Filter sub-pages
            </label>
            <input
              id={filterId}
              type="search"
              value={filterText}
              onChange={(e) => setFilterText(e.target.value)}
              placeholder={`Find page (${pages.length})…`}
              className="sf-input sf-mp-filter"
            />
          </div>
        )}

        <div
          role="tablist"
          aria-label={label}
          aria-orientation={isSidebar ? 'vertical' : 'horizontal'}
          className={isSidebar ? 'sf-mp-tabs sf-mp-tabs-vertical' : 'sf-mp-tabs'}
          onKeyDown={onTabKeyDown}
        >
          {visiblePages.length === 0 ? (
            <div style={{ fontSize: 12, color: '#94a3b8', padding: '4px 8px', display: 'flex', gap: 8, alignItems: 'center' }}>
              <span>No sub-page matched &ldquo;{filterText}&rdquo;</span>
              <button type="button" className="sf-btn" style={{ padding: '2px 8px', fontSize: 11 }} onClick={() => setFilterText('')}>
                Reset
              </button>
            </div>
          ) : (
            visiblePages.map((p) => {
              const globalIdx = pages.findIndex((pg) => pg.id === p.id);
              const selected = !showAll && p.id === current?.id;
              const dotColor = p.tone ? TONE_COLOR[p.tone] : undefined;
              return (
                <button
                  key={p.id}
                  ref={(el) => {
                    tabRefs.current[p.id] = el;
                  }}
                  id={`${baseId}-tab-${p.id}`}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls={`${baseId}-panel-${p.id}`}
                  tabIndex={selected || showAll ? 0 : -1}
                  title={p.summary}
                  className={selected ? 'sf-mp-tab active' : 'sf-mp-tab'}
                  onClick={() => selectPage(p.id)}
                >
                  {selected && !reduced && (
                    <motion.span
                      layoutId={`sf-mp-pill-${baseId}`}
                      className="sf-mp-active-pill"
                      transition={{ type: 'spring', stiffness: 420, damping: 32 }}
                      aria-hidden
                    />
                  )}
                  <span className="sf-mp-num">{String(globalIdx + 1).padStart(2, '0')}</span>
                  {dotColor && <span className="sf-mp-dot" style={{ background: dotColor, boxShadow: `0 0 8px ${dotColor}` }} aria-hidden />}
                  <span className="sf-mp-tab-label">{p.label}</span>
                  {p.badge !== undefined && p.badge !== '' && (
                    <span className="sf-mp-badge">{p.badge}</span>
                  )}
                </button>
              );
            })
          )}
        </div>

        <div className="sf-mp-tools">
          <button
            type="button"
            className="sf-mp-all"
            title={layout === 'sidebar' ? 'Switch to Top Tabs layout' : 'Switch to Left Directory Sidebar layout'}
            aria-pressed={layout === 'sidebar'}
            onClick={toggleLayout}
          >
            {layout === 'sidebar' ? 'Top Tabs' : 'Sidebar Index'}
          </button>
          <button
            type="button"
            className={showIndex ? 'sf-mp-all active' : 'sf-mp-all'}
            aria-pressed={showIndex}
            title="Show interactive card map of all sub-pages in this workspace"
            onClick={() => {
              triggerHaptic('tap');
              setViewMode((m) => (m === 'index' ? 'single' : 'index'));
            }}
          >
            {showIndex ? 'Close Index' : 'Page Index'}
          </button>
          <button
            type="button"
            className={showAll ? 'sf-mp-all active' : 'sf-mp-all'}
            aria-pressed={showAll}
            onClick={() => {
              triggerHaptic('tap');
              setViewMode((m) => (m === 'all' ? 'single' : 'all'));
            }}
          >
            {showAll ? 'Single Page View' : `All Pages (${pages.length})`}
          </button>
        </div>
      </div>

      {/* Main Content Stage */}
      <div className="sf-mp-main">
        {showIndex ? (
          <motion.div
            initial={reduced ? false : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            transition={{ duration: reduced ? 0 : 0.2 }}
            className="sf-mp-index-grid"
            aria-label={`${label} directory overview`}
          >
            {visiblePages.map((p) => {
              const globalIdx = pages.findIndex((pg) => pg.id === p.id);
              const dotColor = p.tone ? TONE_COLOR[p.tone] : '#38bdf8';
              const selected = p.id === current?.id;
              return (
                <button
                  key={`idx-${p.id}`}
                  type="button"
                  onClick={() => selectPage(p.id)}
                  className={selected ? 'sf-mp-index-card active' : 'sf-mp-index-card'}
                >
                  <div style={{ display: 'flex', alignItems: 'center', gap: 8, width: '100%' }}>
                    <span className="sf-mp-num">{String(globalIdx + 1).padStart(2, '0')}</span>
                    <span className="sf-mp-dot" style={{ background: dotColor, boxShadow: `0 0 8px ${dotColor}` }} aria-hidden />
                    {p.category && <span className="sf-mp-cat">{p.category}</span>}
                    {p.badge !== undefined && p.badge !== '' && (
                      <span className="sf-mp-badge" style={{ marginLeft: 'auto' }}>{p.badge}</span>
                    )}
                  </div>
                  <strong style={{ color: '#f8fafc', fontSize: 14, textAlign: 'left' }}>{p.label}</strong>
                  {p.summary && (
                    <span style={{ color: '#94a3b8', fontSize: 12, lineHeight: 1.45, textAlign: 'left' }}>{p.summary}</span>
                  )}
                  {p.kpis && p.kpis.length > 0 && (
                    <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 4 }}>
                      {p.kpis.map((k) => (
                        <span key={k.label} className="sf-mp-kpi">
                          {k.label}: <b>{k.value}</b>
                        </span>
                      ))}
                    </div>
                  )}
                  <span style={{ color: '#38bdf8', fontSize: 11.5, marginTop: 'auto', textAlign: 'left', fontWeight: 600 }}>
                    {selected ? 'Active Page ● Open →' : 'Open Sub-Page →'}
                  </span>
                </button>
              );
            })}
          </motion.div>
        ) : showAll ? (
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
                  {p.category && <span className="sf-mp-cat">{p.category}</span>}
                  <strong>{p.label}</strong>
                  {p.summary && <span className="sf-mp-summary">{p.summary}</span>}
                </div>
                <HydrationBoundary
                  id={`mp-all-${p.id}`}
                  priority={idx === 0 ? 'above-fold' : 'viewport'}
                  deferRender={idx > 1}
                  minHeight={180}
                >
                  <RenderBoundary
                    label={`subpage-${p.id}`}
                    fallback={
                      <div className="sf-glass" style={{ borderRadius: 12, padding: 14, color: '#fda4af', fontSize: 13 }}>
                        Section &ldquo;{p.label}&rdquo; encountered a rendering fault.
                      </div>
                    }
                  >
                    {p.render()}
                  </RenderBoundary>
                </HydrationBoundary>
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
              initial={reduced ? false : { opacity: 0, y: 6 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: reduced ? 0 : 0.18, ease: [0.22, 1, 0.36, 1] }}
              className={printAll && !showAll ? 'sf-no-print' : undefined}
            >
              <div className="sf-mp-context-bar sf-no-print">
                <div className="sf-mp-breadcrumb">
                  <span className="sf-mp-num">
                    Page {activeIdx + 1} / {pages.length}
                  </span>
                  {current.category && <span className="sf-mp-cat">{current.category}</span>}
                  <strong style={{ color: '#f8fafc', fontSize: 13 }}>{current.label}</strong>
                  {current.summary && <span style={{ color: '#94a3b8' }}>— {current.summary}</span>}
                </div>
                <div style={{ display: 'flex', gap: 6, alignItems: 'center', marginLeft: 'auto', flexWrap: 'wrap' }}>
                  {current.kpis?.map((k) => (
                    <span
                      key={k.label}
                      className="sf-mp-kpi"
                      style={k.tone ? { borderColor: `${TONE_COLOR[k.tone]}55`, color: TONE_COLOR[k.tone] } : undefined}
                    >
                      <span style={{ opacity: 0.78 }}>{k.label}:</span> <b>{k.value}</b>
                    </span>
                  ))}
                  <button
                    type="button"
                    className="sf-btn"
                    style={{ padding: '4px 9px', fontSize: 11 }}
                    onClick={copyCurrentLink}
                    title={`Copy direct link to ${current.label} (?${queryParam}=${current.id})`}
                  >
                    {copiedLink ? 'Link Copied ✓' : 'Copy View Link'}
                  </button>
                </div>
              </div>

              <HydrationBoundary
                id={`mp-${queryParam}-${current.id}`}
                priority="critical"
              >
                <RenderBoundary
                  label={`subpage-${current.id}`}
                  fallback={
                    <div className="sf-glass" style={{ borderRadius: 12, padding: 16, color: '#fda4af', fontSize: 13 }}>
                      Sub-page &ldquo;{current.label}&rdquo; hit an unexpected error. Switch to another sub-page above or reload the view.
                    </div>
                  }
                >
                  {current.render()}
                </RenderBoundary>
              </HydrationBoundary>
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
            <div className="sf-mp-pager-center">
              <div className="sf-mp-dots" role="group" aria-label="Quick page jump">
                {pages.map((p, idx) => (
                  <button
                    key={`dot-${p.id}`}
                    type="button"
                    className={p.id === current?.id ? 'sf-mp-page-dot active' : 'sf-mp-page-dot'}
                    onClick={() => selectPage(p.id)}
                    title={`${String(idx + 1).padStart(2, '0')} · ${p.label}`}
                    aria-label={`Jump to page ${idx + 1}: ${p.label}`}
                  />
                ))}
              </div>
              <span style={{ fontSize: 11.5, color: '#64748b', fontFamily: 'var(--font-mono), monospace' }}>
                {activeIdx + 1} / {pages.length} · [ / ] or ← →
              </span>
            </div>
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
      </div>

      {/* Print-All Mirror for A4 PDF exports — mounted only during print media */}
      {printAll && printing && !showAll && (
        <div className="sf-print-all-pages" aria-hidden="true">
          {pages.map((p) => (
            <div key={`print-${p.id}`} className="sf-print-section">
              <RenderBoundary
                label={`print-subpage-${p.id}`}
                fallback={<div className="sf-glass" style={{ padding: 14 }}>Section &ldquo;{p.label}&rdquo; unavailable in print export.</div>}
              >
                {p.render()}
              </RenderBoundary>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}

export default memo(MultiPageWorkspace);
