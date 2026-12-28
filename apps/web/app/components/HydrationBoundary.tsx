'use client';
import { memo, useEffect, useRef, type ReactNode } from 'react';
import { usePathname } from 'next/navigation';
import {
  hydrationEngine,
  useElementHydration,
  useHydrationSnapshot,
  type HydrationPriority,
} from '../lib/hydrationEngine';

/**
 * Route-level hydration orchestrator mounted once in AppShell.
 * Synchronizes route transitions, marks shell -> interactive -> idle-complete
 * deterministically across every route in the application.
 */
export function HydrationRouteTracker() {
  const pathname = usePathname() || '/';

  useEffect(() => {
    hydrationEngine.activateRoute(pathname);
    let cancelled = false;
    queueMicrotask(() => {
      if (!cancelled) hydrationEngine.markRouteInteractive();
    });
    const win = window as Window & {
      requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
      cancelIdleCallback?: (id: number) => void;
    };
    let idleId = 0;
    let timerId = 0;
    if (typeof win.requestIdleCallback === 'function') {
      idleId = win.requestIdleCallback(() => hydrationEngine.markRouteIdleComplete(), { timeout: 600 });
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
 * Element-level progressive hydration wrapper preserving layout stability (zero CLS)
 * and registering each element cleanly with the MultiPageHydrationEngine.
 */
function HydrationBoundaryInner({
  id,
  priority = 'viewport',
  minHeight,
  className,
  fallback,
  children,
}: {
  id: string;
  priority?: HydrationPriority;
  minHeight?: number;
  className?: string;
  fallback?: ReactNode;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const { ready, status } = useElementHydration(id, priority, ref);

  return (
    <div
      ref={ref}
      className={className}
      data-sf-hydration-id={id}
      data-sf-hydration={status}
      data-sf-hydration-priority={priority}
      style={minHeight && !ready ? { minHeight } : undefined}
    >
      {ready ? children : (fallback ?? children)}
    </div>
  );
}

export const HydrationBoundary = memo(HydrationBoundaryInner);

/**
 * Compact glassmorphic telemetry pill showing live multi-page hydration engine state.
 */
export function HydrationStatusPill() {
  const snap = useHydrationSnapshot();
  const hasElements = snap.totalElements > 0;
  const pct = hasElements ? Math.round(snap.hydrationRatio * 100) : null;
  const toneColor =
    snap.phase === 'idle-complete'
      ? '#34d399'
      : snap.phase === 'interactive'
        ? '#22d3ee'
        : '#fbbf24';
  const statusText =
    snap.phase === 'ssr'
      ? 'BOOT'
      : hasElements
        ? `${snap.hydratedElements}/${snap.totalElements} (${pct}%)`
        : 'READY';

  return (
    <div
      className="sf-hydration-pill"
      role="status"
      aria-live="off"
      data-sf-hydration-phase={snap.phase}
      title={
        hasElements
          ? `Route ${snap.route} · ${snap.hydratedElements}/${snap.totalElements} tracked elements hydrated in ${snap.elapsedMs}ms`
          : `Route ${snap.route} · Shell interactive in ${snap.elapsedMs}ms`
      }
    >
      <span className="sf-hydration-dot" style={{ background: toneColor, boxShadow: `0 0 8px ${toneColor}` }} />
      <span className="sf-hydration-label">
        HYDRATION {statusText}
      </span>
      <span className="sf-hydration-meta">{snap.elapsedMs}ms</span>
    </div>
  );
}
