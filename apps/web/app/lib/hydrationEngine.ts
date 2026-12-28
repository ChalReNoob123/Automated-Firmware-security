'use client';
import { useEffect, useRef, useState, useSyncExternalStore, type RefObject } from 'react';
import { useHydrated } from './useHydrated';

export type HydrationPriority = 'critical' | 'above-fold' | 'viewport' | 'idle';
export type RouteHydrationPhase = 'ssr' | 'shell-hydrated' | 'interactive' | 'idle-complete';

export type ElementHydrationEntry = {
  id: string;
  route: string;
  priority: HydrationPriority;
  hydrated: boolean;
  registeredAt: number;
  hydratedAt: number | null;
};

export type HydrationSnapshot = {
  route: string;
  generation: number;
  phase: RouteHydrationPhase;
  routeStartedAt: number;
  shellHydratedAt: number | null;
  interactiveAt: number | null;
  idleCompleteAt: number | null;
  totalElements: number;
  hydratedElements: number;
  pendingCritical: number;
  pendingViewport: number;
  pendingIdle: number;
  hydrationRatio: number;
  elapsedMs: number;
};

const MAX_ROUTES_HISTORY = 12;

class MultiPageHydrationEngine {
  private route = '/';
  private generation = 0;
  private phase: RouteHydrationPhase = 'ssr';
  private routeStartedAt = 0;
  private shellHydratedAt: number | null = null;
  private interactiveAt: number | null = null;
  private idleCompleteAt: number | null = null;
  private elements = new Map<string, ElementHydrationEntry>();
  private history: { route: string; phase: RouteHydrationPhase; elapsedMs: number; count: number }[] = [];
  private listeners = new Set<() => void>();
  private snapshotCache: HydrationSnapshot;

  constructor() {
    this.snapshotCache = this.buildSnapshot();
  }

  private now(): number {
    return typeof performance !== 'undefined' ? performance.now() : Date.now();
  }

  private emit() {
    this.snapshotCache = this.buildSnapshot();
    for (const fn of this.listeners) fn();
  }

  private buildSnapshot(): HydrationSnapshot {
    let total = 0;
    let hydrated = 0;
    let pendingCritical = 0;
    let pendingViewport = 0;
    let pendingIdle = 0;
    for (const entry of this.elements.values()) {
      if (entry.route !== this.route) continue;
      total += 1;
      if (entry.hydrated) {
        hydrated += 1;
      } else if (entry.priority === 'critical' || entry.priority === 'above-fold') {
        pendingCritical += 1;
      } else if (entry.priority === 'viewport') {
        pendingViewport += 1;
      } else {
        pendingIdle += 1;
      }
    }
    const end = this.idleCompleteAt ?? this.interactiveAt ?? this.shellHydratedAt ?? this.routeStartedAt;
    const elapsedMs = this.routeStartedAt > 0 ? Math.max(0, Math.round((end - this.routeStartedAt) * 10) / 10) : 0;
    return {
      route: this.route,
      generation: this.generation,
      phase: this.phase,
      routeStartedAt: this.routeStartedAt,
      shellHydratedAt: this.shellHydratedAt,
      interactiveAt: this.interactiveAt,
      idleCompleteAt: this.idleCompleteAt,
      totalElements: total,
      hydratedElements: hydrated,
      pendingCritical,
      pendingViewport,
      pendingIdle,
      hydrationRatio: total > 0 ? hydrated / total : this.phase === 'ssr' ? 0 : 1,
      elapsedMs,
    };
  }

  private recomputePhase() {
    const snap = this.buildSnapshot();
    if (this.phase === 'ssr') return;
    if (snap.pendingCritical === 0 && this.interactiveAt === null) {
      this.interactiveAt = this.now();
      this.phase = 'interactive';
    }
    if (snap.pendingCritical === 0 && snap.pendingViewport === 0 && snap.pendingIdle === 0) {
      if (this.idleCompleteAt === null && this.phase === 'interactive') {
        this.idleCompleteAt = this.now();
        this.phase = 'idle-complete';
      }
    }
  }

  activateRoute(nextRoute: string): number {
    const clean = nextRoute || '/';
    if (this.route === clean && this.generation > 0) return this.generation;
    if (this.generation > 0) {
      const prev = this.buildSnapshot();
      this.history.unshift({
        route: prev.route,
        phase: prev.phase,
        elapsedMs: prev.elapsedMs,
        count: prev.hydratedElements,
      });
      if (this.history.length > MAX_ROUTES_HISTORY) this.history.length = MAX_ROUTES_HISTORY;
    }
    this.route = clean;
    this.generation += 1;
    this.elements.clear();
    this.routeStartedAt = this.now();
    this.shellHydratedAt = this.routeStartedAt;
    this.interactiveAt = null;
    this.idleCompleteAt = null;
    this.phase = 'shell-hydrated';
    this.emit();
    return this.generation;
  }

  registerElement(id: string, priority: HydrationPriority, route = this.route): string {
    const key = `${route}::${id}`;
    if (!this.elements.has(key)) {
      this.elements.set(key, {
        id,
        route,
        priority,
        hydrated: false,
        registeredAt: this.now(),
        hydratedAt: null,
      });
      this.emit();
    }
    return key;
  }

  markElementHydrated(id: string, route = this.route) {
    const key = `${route}::${id}`;
    const existing = this.elements.get(key);
    if (!existing) {
      this.elements.set(key, {
        id,
        route,
        priority: 'critical',
        hydrated: true,
        registeredAt: this.now(),
        hydratedAt: this.now(),
      });
      this.recomputePhase();
      this.emit();
      return;
    }
    if (existing.hydrated) return;
    existing.hydrated = true;
    existing.hydratedAt = this.now();
    this.recomputePhase();
    this.emit();
  }

  unregisterElement(id: string, route = this.route) {
    const key = `${route}::${id}`;
    if (this.elements.delete(key)) {
      this.recomputePhase();
      this.emit();
    }
  }

  markRouteInteractive() {
    if (this.phase === 'ssr') this.phase = 'shell-hydrated';
    if (this.interactiveAt === null) {
      this.interactiveAt = this.now();
      this.phase = 'interactive';
    }
    this.recomputePhase();
    this.emit();
  }

  markRouteIdleComplete() {
    if (this.interactiveAt === null) this.interactiveAt = this.now();
    this.idleCompleteAt = this.now();
    this.phase = 'idle-complete';
    this.emit();
  }

  getSnapshot = (): HydrationSnapshot => this.snapshotCache;

  getHistory = () => this.history;

  subscribe = (listener: () => void): (() => void) => {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  };
}

export const hydrationEngine = new MultiPageHydrationEngine();

const SERVER_SNAPSHOT: HydrationSnapshot = {
  route: '/',
  generation: 0,
  phase: 'ssr',
  routeStartedAt: 0,
  shellHydratedAt: null,
  interactiveAt: null,
  idleCompleteAt: null,
  totalElements: 0,
  hydratedElements: 0,
  pendingCritical: 0,
  pendingViewport: 0,
  pendingIdle: 0,
  hydrationRatio: 0,
  elapsedMs: 0,
};

const getServerSnapshot = (): HydrationSnapshot => SERVER_SNAPSHOT;

/** Subscribe to live multi-page hydration engine metrics with zero SSR mismatch. */
export function useHydrationSnapshot(): HydrationSnapshot {
  return useSyncExternalStore(
    hydrationEngine.subscribe,
    hydrationEngine.getSnapshot,
    getServerSnapshot,
  );
}

/**
 * Coordinates per-element hydration inside the MultiPageHydrationEngine.
 * - `critical` / `above-fold`: hydrates synchronously right after client mount.
 * - `viewport`: waits until element enters viewport via IntersectionObserver.
 * - `idle`: defers to requestIdleCallback (or 180ms fallback) so TBT stays near zero.
 */
export function useElementHydration(
  elementId: string,
  priority: HydrationPriority = 'viewport',
  hostRef?: RefObject<HTMLElement | null>,
): { ready: boolean; status: 'ssr' | 'queued' | 'hydrated' } {
  const globalHydrated = useHydrated();
  const [ready, setReady] = useState(false);
  const routeRef = useRef<string>('');

  useEffect(() => {
    if (!globalHydrated) return;
    const activeRoute = hydrationEngine.getSnapshot().route;
    routeRef.current = activeRoute;
    hydrationEngine.registerElement(elementId, priority, activeRoute);

    if (priority === 'critical') {
      setReady(true);
      hydrationEngine.markElementHydrated(elementId, activeRoute);
      return () => hydrationEngine.unregisterElement(elementId, activeRoute);
    }

    if (priority === 'above-fold') {
      const raf = requestAnimationFrame(() => {
        setReady(true);
        hydrationEngine.markElementHydrated(elementId, activeRoute);
      });
      return () => {
        cancelAnimationFrame(raf);
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }

    if (priority === 'idle') {
      const win = window as Window & {
        requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
        cancelIdleCallback?: (id: number) => void;
      };
      if (typeof win.requestIdleCallback === 'function') {
        const id = win.requestIdleCallback(
          () => {
            setReady(true);
            hydrationEngine.markElementHydrated(elementId, activeRoute);
          },
          { timeout: 350 },
        );
        return () => {
          win.cancelIdleCallback?.(id);
          hydrationEngine.unregisterElement(elementId, activeRoute);
        };
      }
      const t = window.setTimeout(() => {
        setReady(true);
        hydrationEngine.markElementHydrated(elementId, activeRoute);
      }, 120);
      return () => {
        window.clearTimeout(t);
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }

    // priority === 'viewport'
    const el = hostRef?.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      setReady(true);
      hydrationEngine.markElementHydrated(elementId, activeRoute);
      return () => hydrationEngine.unregisterElement(elementId, activeRoute);
    }
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          setReady(true);
          hydrationEngine.markElementHydrated(elementId, activeRoute);
          io.disconnect();
        }
      },
      { rootMargin: '180px 0px' },
    );
    io.observe(el);
    return () => {
      io.disconnect();
      hydrationEngine.unregisterElement(elementId, activeRoute);
    };
  }, [globalHydrated, elementId, priority, hostRef]);

  if (!globalHydrated) return { ready: false, status: 'ssr' };
  return { ready, status: ready ? 'hydrated' : 'queued' };
}
