'use client';
import { memo, useCallback, useEffect, useRef, useState, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { usePathname } from 'next/navigation';
import {
  hydrationEngine,
  useElementHydration,
  useHydrationSnapshot,
  type HydrationPriority,
  type HydrationTierOverride,
} from '../lib/hydrationEngine';

/**
 * Route-level dynamic hydration orchestrator mounted once in AppShell.
 * Starts passive PerformanceObserver telemetry (longtask/CLS/LCP), exposes
 * `window.__SF_HYDRATION__`, and tracks route transitions deterministically.
 */
export function HydrationRouteTracker() {
  const pathname = usePathname() || '/';

  useEffect(() => {
    return hydrationEngine.startTelemetry();
  }, []);

  useEffect(() => {
    const onBeforePrint = () => hydrationEngine.hydrateAll();
    window.addEventListener('beforeprint', onBeforePrint);
    return () => window.removeEventListener('beforeprint', onBeforePrint);
  }, []);

  useEffect(() => {
    hydrationEngine.activateRoute(pathname);
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) hydrationEngine.markRouteInteractive();
    });
    const { idleTimeoutMs } = hydrationEngine.getSnapshot().budgets;
    const win = window as Window & {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
      cancelIdleCallback?: (id: number) => void;
    };
    let idleId = 0;
    let timerId = 0;
    if (typeof win.requestIdleCallback === 'function') {
      idleId = win.requestIdleCallback(() => hydrationEngine.markRouteIdleComplete(), {
        timeout: Math.max(250, idleTimeoutMs + 180),
      });
    } else {
      timerId = window.setTimeout(() => hydrationEngine.markRouteIdleComplete(), 220);
    }
    return () => {
      cancelled = true;
      if (idleId) win.cancelIdleCallback?.(idleId);
      if (timerId) window.clearTimeout(timerId);
    };
  }, [pathname]);

  return null;
}

/**
 * Element-level progressive hydration wrapper preserving layout stability (zero CLS).
 * - When `deferRender` is true (or `fallback` is supplied), renders a crisp glass
 *   skeleton shimmer until hydrated so heavy below-the-fold subtrees don't stall boot.
 * - Hovering, focusing, or touching a queued boundary promotes it immediately.
 * - Reveal animations settle cleanly to `transform: none` to keep text razor sharp.
 */
function HydrationBoundaryInner({
  id,
  priority = 'viewport',
  minHeight,
  deferRender = false,
  className,
  fallback,
  children,
}: {
  id: string;
  priority?: HydrationPriority;
  minHeight?: number;
  deferRender?: boolean;
  className?: string;
  fallback?: ReactNode;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { ready, status, tier, enableMotion, promote } = useElementHydration(id, priority, ref);
  const shouldDefer = Boolean(fallback) || deferRender;

  const placeholder = fallback ?? (
    <div
      className="sf-hydration-skeleton"
      role="status"
      aria-label={`Loading ${id}`}
      style={{ minHeight: minHeight ?? 140 }}
    >
      <div className="sf-hydration-skeleton-bar" style={{ width: '34%' }} />
      <div className="sf-hydration-skeleton-bar" style={{ width: '78%' }} />
      <div className="sf-hydration-skeleton-bar" style={{ width: '56%' }} />
    </div>
  );

  return (
    <div
      ref={ref}
      className={className ? `sf-hydration-boundary ${className}` : 'sf-hydration-boundary'}
      data-sf-hydration-id={id}
      data-sf-hydration={status}
      data-sf-hydration-priority={priority}
      data-sf-hydration-tier={tier}
      data-sf-motion={enableMotion ? 'on' : 'off'}
      style={minHeight && !ready ? { minHeight } : undefined}
      onPointerEnter={!ready ? promote : undefined}
      onFocusCapture={!ready ? promote : undefined}
      onTouchStart={!ready ? promote : undefined}
    >
      {ready ? children : (shouldDefer ? placeholder : children)}
    </div>
  );
}

export const HydrationBoundary = memo(HydrationBoundaryInner);

const TIER_OPTIONS: HydrationTierOverride[] = ['auto', 'ultra', 'balanced', 'saver'];

/**
 * Interactive glassmorphic telemetry pill + live diagnostics popover showing
 * Dynamic Hydration Engine v2 state, Web Vitals, device profile, and tier control.
 */
export function HydrationStatusPill() {
  const snap = useHydrationSnapshot();
  const [open, setOpen] = useState(false);
  const [coords, setCoords] = useState<{ left: number; bottom: number } | null>(null);
  const wrapRef = useRef<HTMLDivElement>(null);
  const popoverRef = useRef<HTMLElement>(null);

  const updateCoords = useCallback(() => {
    const el = wrapRef.current;
    if (!el) return;
    const rect = el.getBoundingClientRect();
    const width = Math.min(370, window.innerWidth * 0.88);
    const left = Math.max(12, Math.min(rect.left, window.innerWidth - width - 12));
    const bottom = Math.max(12, window.innerHeight - rect.top + 10);
    setCoords({ left, bottom });
  }, []);

  const toggle = useCallback(() => {
    setOpen((v) => {
      if (!v) updateCoords();
      return !v;
    });
  }, [updateCoords]);

  useEffect(() => {
    if (!open) return;
    updateCoords();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onClickOutside = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        wrapRef.current &&
        !wrapRef.current.contains(target) &&
        (!popoverRef.current || !popoverRef.current.contains(target))
      ) {
        setOpen(false);
      }
    };
    const onReposition = () => updateCoords();
    window.addEventListener('keydown', onKey);
    window.addEventListener('resize', onReposition, { passive: true });
    window.addEventListener('scroll', onReposition, { passive: true });
    document.addEventListener('mousedown', onClickOutside);
    return () => {
      window.removeEventListener('keydown', onKey);
      window.removeEventListener('resize', onReposition);
      window.removeEventListener('scroll', onReposition);
      document.removeEventListener('mousedown', onClickOutside);
    };
  }, [open, updateCoords]);

  const hasElements = snap.totalElements > 0;
  const pct = hasElements ? Math.round(snap.hydrationRatio * 100) : snap.phase === 'ssr' ? 0 : 100;
  const toneColor =
    snap.phase === 'idle-complete'
      ? '#34d399'
      : snap.phase === 'interactive'
        ? '#22d3ee'
        : '#fbbf24';
  const tierColor =
    snap.tier === 'ultra' ? '#38bdf8' : snap.tier === 'balanced' ? '#a78bfa' : '#fbbf24';
  const gradeColor =
    snap.grade === 'A+' || snap.grade === 'A'
      ? '#34d399'
      : snap.grade === 'B'
        ? '#38bdf8'
        : '#fbbf24';
  const statusText =
    snap.phase === 'ssr'
      ? 'BOOT'
      : hasElements
        ? `${snap.hydratedElements}/${snap.totalElements} (${pct}%)`
        : 'READY';

  const exportJson = useCallback(() => {
    const report = hydrationEngine.exportReport();
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `sentinelforge-hydration-${snap.route === '/' ? 'home' : snap.route.replace(/\W+/g, '-')}.json`;
    a.click();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }, [snap.route]);

  const elements = open ? hydrationEngine.getElements() : [];
  const history = open ? hydrationEngine.getHistory().slice(0, 5) : [];

  return (
    <div ref={wrapRef} className="sf-hydration-anchor">
      <button
        type="button"
        className="sf-hydration-pill"
        aria-expanded={open}
        aria-haspopup="dialog"
        data-sf-hydration-phase={snap.phase}
        data-sf-hydration-tier={snap.tier}
        onClick={toggle}
        title={
          hasElements
            ? `Dynamic Hydration (${snap.tier.toUpperCase()}) · ${snap.hydratedElements}/${snap.totalElements} elements in ${snap.elapsedMs}ms — click for diagnostics`
            : `Dynamic Hydration (${snap.tier.toUpperCase()}) · Shell interactive in ${snap.elapsedMs}ms — click for diagnostics`
        }
      >
        <span className="sf-hydration-dot" style={{ background: toneColor, boxShadow: `0 0 8px ${toneColor}` }} />
        <span className="sf-hydration-label">
          HYDRATION {statusText}
        </span>
        <span className="sf-hydration-tier" style={{ color: tierColor }}>
          {snap.tier.toUpperCase()}
        </span>
        <span className="sf-hydration-grade" style={{ color: gradeColor }}>
          {snap.grade}
        </span>
        <span className="sf-hydration-meta">{snap.elapsedMs}ms</span>
      </button>

      {open &&
        coords &&
        typeof document !== 'undefined' &&
        createPortal(
          <section
            ref={popoverRef}
            className="sf-hydration-popover sf-glass"
            role="dialog"
            aria-label="Dynamic Hydration Engine Diagnostics"
            style={{ position: 'fixed', left: coords.left, bottom: coords.bottom }}
          >
          <div className="sf-hydration-pop-head">
            <div>
              <strong>Dynamic Hydration Engine v3</strong>
              <div className="sf-hydration-pop-sub">
                {snap.route} · Score{' '}
                <span style={{ color: gradeColor, fontWeight: 700 }}>
                  {snap.score}/100 ({snap.grade})
                </span>{' '}
                · {snap.phase}
              </div>
            </div>
            <button
              type="button"
              className="sf-hydration-pop-close"
              onClick={() => setOpen(false)}
              aria-label="Close Hydration Diagnostics"
            >
              ✕
            </button>
          </div>

          <div className="sf-hydration-progress-track" aria-hidden="true">
            <div
              className="sf-hydration-progress-fill"
              style={{ width: `${Math.max(4, pct)}%`, background: `linear-gradient(90deg, ${tierColor}, ${toneColor})` }}
            />
          </div>

          <div className="sf-hydration-tier-row" role="group" aria-label="Hydration tier override">
            {TIER_OPTIONS.map((mode) => {
              const active = snap.tierOverride === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  className={active ? 'sf-hydration-tier-btn active' : 'sf-hydration-tier-btn'}
                  onClick={() => hydrationEngine.setTierOverride(mode)}
                >
                  {mode.toUpperCase()}
                </button>
              );
            })}
          </div>

          <div className="sf-hydration-kv-grid">
            <div>
              <span>Interactive</span>
              <b>{snap.elapsedMs}ms</b>
            </div>
            <div>
              <span>Idle Complete</span>
              <b>{snap.idleElapsedMs !== null ? `${snap.idleElapsedMs}ms` : '…'}</b>
            </div>
            <div>
              <span>CLS</span>
              <b style={{ color: snap.clsScore <= 0.1 ? '#34d399' : '#fbbf24' }}>{snap.clsScore.toFixed(3)}</b>
            </div>
            <div>
              <span>LCP</span>
              <b>{snap.lcpMs !== null ? `${snap.lcpMs}ms` : '—'}</b>
            </div>
            <div>
              <span>INP</span>
              <b style={{ color: snap.inpMs === null || snap.inpMs <= 200 ? '#34d399' : '#fbbf24' }}>
                {snap.inpMs !== null ? `${snap.inpMs}ms` : '—'}
              </b>
            </div>
            <div>
              <span>Long Tasks</span>
              <b style={{ color: snap.longTasks === 0 ? '#34d399' : '#fb7185' }}>{snap.longTasks}</b>
            </div>
            <div>
              <span>Particles / Warm</span>
              <b>{snap.budgets.particleCount} / {snap.warmRoutesCount}</b>
            </div>
          </div>

          <div className="sf-hydration-profile">
            NET: <b>{snap.profile.effectiveType.toUpperCase()}</b>
            {snap.profile.saveData ? ' (Save-Data)' : ''} · CPU: <b>{snap.profile.cores}c</b>
            {snap.profile.memoryGb ? ` · RAM: ${snap.profile.memoryGb}GB` : ''} · Blur:{' '}
            <b>{snap.budgets.glassBlurPx}px</b> · IO: <b>{snap.budgets.rootMargin}</b>
            {snap.scrollingFast ? ' · SCROLL-GATE' : ''}
          </div>

          <div className="sf-hydration-actions">
            <button
              type="button"
              className="sf-hydration-tier-btn"
              onClick={() => hydrationEngine.hydrateAll()}
            >
              Hydrate All
            </button>
            <button
              type="button"
              className="sf-hydration-tier-btn"
              onClick={exportJson}
            >
              Export JSON
            </button>
          </div>

          {elements.length > 0 && (
            <div className="sf-hydration-section">
              <div className="sf-hydration-section-title">Active Route Elements ({elements.length})</div>
              <div className="sf-hydration-el-list">
                {elements.slice(0, 8).map((el) => {
                  const dur =
                    el.hydratedAt !== null
                      ? `${Math.max(0, Math.round((el.hydratedAt - el.registeredAt) * 10) / 10)}ms`
                      : 'queued';
                  return (
                    <div key={el.id} className="sf-hydration-el-row">
                      <span className="sf-hydration-el-id">{el.id}</span>
                      <span className="sf-hydration-el-meta">
                        {el.priority} · {el.promotedByUser ? 'hover ' : ''}
                        {dur}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>
          )}

          {history.length > 0 && (
            <div className="sf-hydration-section">
              <div className="sf-hydration-section-title">Route Waterfall History</div>
              <div className="sf-hydration-el-list">
                {history.map((h, i) => (
                  <div key={`${h.route}-${i}`} className="sf-hydration-el-row">
                    <span className="sf-hydration-el-id">{h.route}</span>
                    <span className="sf-hydration-el-meta">
                      {h.tier} · {h.count} el · {h.elapsedMs}ms
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
          </section>,
          document.body,
        )}
    </div>
  );
}
