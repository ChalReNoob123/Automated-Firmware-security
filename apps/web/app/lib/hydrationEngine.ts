'use client';
import { useEffect, useRef, useState, useSyncExternalStore, type RefObject } from 'react';
import { useHydrated } from './useHydrated';
import { getRenderEngineSnapshot, subscribeRenderEngine } from './renderEngine';

export type HydrationPriority = 'critical' | 'above-fold' | 'viewport' | 'idle';
export type RouteHydrationPhase = 'ssr' | 'shell-hydrated' | 'interactive' | 'idle-complete';
export type HydrationTier = 'ultra' | 'balanced' | 'saver';
export type HydrationTierOverride = 'auto' | HydrationTier;

export type HydrationDeviceProfile = {
  effectiveType: string;
  saveData: boolean;
  cores: number;
  memoryGb: number | null;
  reducedMotion: boolean;
  reducedTransparency: boolean;
  softwareRasterizer: boolean;
  degradeLevel: number;
};

export type HydrationBudgets = {
  rootMargin: string;
  idleTimeoutMs: number;
  staggerMs: number;
  enableRevealMotion: boolean;
  particleCount: number;
};

export type ElementHydrationEntry = {
  id: string;
  route: string;
  priority: HydrationPriority;
  hydrated: boolean;
  promotedByUser: boolean;
  registeredAt: number;
  hydratedAt: number | null;
};

export type RouteHistoryEntry = {
  route: string;
  phase: RouteHydrationPhase;
  tier: HydrationTier;
  elapsedMs: number;
  idleElapsedMs: number | null;
  count: number;
  longTasks: number;
};

export type HydrationSnapshot = {
  route: string;
  generation: number;
  phase: RouteHydrationPhase;
  tier: HydrationTier;
  tierOverride: HydrationTierOverride;
  budgets: HydrationBudgets;
  profile: HydrationDeviceProfile;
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
  idleElapsedMs: number | null;
  longTasks: number;
  clsScore: number;
  lcpMs: number | null;
};

const MAX_ROUTES_HISTORY = 12;
const TIER_STORAGE_KEY = 'sf_hydration_tier_v2';

const TIER_BUDGETS: Record<HydrationTier, HydrationBudgets> = {
  ultra: {
    rootMargin: '260px 0px',
    idleTimeoutMs: 220,
    staggerMs: 0,
    enableRevealMotion: true,
    particleCount: 84,
  },
  balanced: {
    rootMargin: '140px 0px',
    idleTimeoutMs: 420,
    staggerMs: 24,
    enableRevealMotion: true,
    particleCount: 56,
  },
  saver: {
    rootMargin: '60px 0px',
    idleTimeoutMs: 850,
    staggerMs: 48,
    enableRevealMotion: false,
    particleCount: 28,
  },
};

export function getBudgetsForTier(tier: HydrationTier): HydrationBudgets {
  return TIER_BUDGETS[tier];
}

const DEFAULT_PROFILE: HydrationDeviceProfile = {
  effectiveType: '4g',
  saveData: false,
  cores: 8,
  memoryGb: null,
  reducedMotion: false,
  reducedTransparency: false,
  softwareRasterizer: false,
  degradeLevel: 0,
};

/**
 * Pure tier resolver (exported for deterministic unit testing).
 * Evaluates explicit user override first, then adapts dynamically to network,
 * device capability, accessibility preferences, GPU health, and long tasks.
 */
export function computeHydrationTier(
  profile: HydrationDeviceProfile,
  override: HydrationTierOverride = 'auto',
  routeLongTasks = 0,
): HydrationTier {
  if (override !== 'auto') return override;

  if (
    profile.saveData ||
    profile.reducedMotion ||
    profile.effectiveType === 'slow-2g' ||
    profile.effectiveType === '2g' ||
    profile.softwareRasterizer ||
    profile.degradeLevel >= 2 ||
    (profile.memoryGb !== null && profile.memoryGb <= 2) ||
    profile.cores <= 2 ||
    routeLongTasks >= 6
  ) {
    return 'saver';
  }

  if (
    profile.effectiveType === '3g' ||
    profile.reducedTransparency ||
    profile.degradeLevel === 1 ||
    (profile.memoryGb !== null && profile.memoryGb <= 4) ||
    profile.cores <= 4 ||
    routeLongTasks >= 3
  ) {
    return 'balanced';
  }

  return 'ultra';
}

type NetworkConnectionLike = {
  effectiveType?: string;
  saveData?: boolean;
  addEventListener?: (type: string, cb: () => void) => void;
  removeEventListener?: (type: string, cb: () => void) => void;
};

type NavigatorWithHints = Navigator & {
  connection?: NetworkConnectionLike;
  deviceMemory?: number;
};

function detectDeviceProfile(): HydrationDeviceProfile {
  if (typeof window === 'undefined' || typeof navigator === 'undefined') {
    return DEFAULT_PROFILE;
  }
  const nav = navigator as NavigatorWithHints;
  const conn = nav.connection;
  const engine = getRenderEngineSnapshot();
  return {
    effectiveType: typeof conn?.effectiveType === 'string' ? conn.effectiveType : '4g',
    saveData: Boolean(conn?.saveData),
    cores: Number.isFinite(nav.hardwareConcurrency) && nav.hardwareConcurrency > 0 ? nav.hardwareConcurrency : 4,
    memoryGb: typeof nav.deviceMemory === 'number' && Number.isFinite(nav.deviceMemory) ? nav.deviceMemory : null,
    reducedMotion: window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false,
    reducedTransparency: window.matchMedia?.('(prefers-reduced-transparency: reduce)')?.matches ?? false,
    softwareRasterizer: engine.softwareRasterizer,
    degradeLevel: engine.degradeLevel,
  };
}

class MultiPageHydrationEngine {
  private route = '/';
  private generation = 0;
  private phase: RouteHydrationPhase = 'ssr';
  private tierOverride: HydrationTierOverride = 'auto';
  private profile: HydrationDeviceProfile = DEFAULT_PROFILE;
  private routeStartedAt = 0;
  private shellHydratedAt: number | null = null;
  private interactiveAt: number | null = null;
  private idleCompleteAt: number | null = null;
  private longTasks = 0;
  private clsScore = 0;
  private lcpMs: number | null = null;
  private elements = new Map<string, ElementHydrationEntry>();
  private history: RouteHistoryEntry[] = [];
  private listeners = new Set<() => void>();
  private promoteCallbacks = new Map<string, () => void>();
  private observersStarted = false;
  private cleanupFns: (() => void)[] = [];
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

  private readStoredOverride(): HydrationTierOverride {
    if (typeof window === 'undefined') return 'auto';
    try {
      const v = window.localStorage.getItem(TIER_STORAGE_KEY);
      if (v === 'auto' || v === 'ultra' || v === 'balanced' || v === 'saver') return v;
    } catch {
      /* ignore storage errors */
    }
    return 'auto';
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
    const end = this.interactiveAt ?? this.shellHydratedAt ?? this.routeStartedAt;
    const elapsedMs = this.routeStartedAt > 0 ? Math.max(0, Math.round((end - this.routeStartedAt) * 10) / 10) : 0;
    const idleElapsedMs =
      this.routeStartedAt > 0 && this.idleCompleteAt !== null
        ? Math.max(elapsedMs, Math.round((this.idleCompleteAt - this.routeStartedAt) * 10) / 10)
        : null;
    const tier = computeHydrationTier(this.profile, this.tierOverride, this.longTasks);
    return {
      route: this.route,
      generation: this.generation,
      phase: this.phase,
      tier,
      tierOverride: this.tierOverride,
      budgets: getBudgetsForTier(tier),
      profile: this.profile,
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
      idleElapsedMs,
      longTasks: this.longTasks,
      clsScore: Math.round(this.clsScore * 1000) / 1000,
      lcpMs: this.lcpMs !== null ? Math.round(this.lcpMs) : null,
    };
  }

  private recomputePhase() {
    if (this.phase === 'ssr') return;
    const snap = this.buildSnapshot();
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

  /**
   * Starts passive PerformanceObserver telemetry, device/network listeners,
   * renderEngine subscription, and exposes `window.__SF_HYDRATION__` bridge.
   */
  startTelemetry(): () => void {
    if (typeof window === 'undefined') return () => {};
    if (this.observersStarted) return () => {};
    this.observersStarted = true;
    this.tierOverride = this.readStoredOverride();
    this.profile = detectDeviceProfile();
    this.emit();

    const refreshProfile = () => {
      const next = detectDeviceProfile();
      if (
        next.effectiveType !== this.profile.effectiveType ||
        next.saveData !== this.profile.saveData ||
        next.reducedMotion !== this.profile.reducedMotion ||
        next.reducedTransparency !== this.profile.reducedTransparency ||
        next.softwareRasterizer !== this.profile.softwareRasterizer ||
        next.degradeLevel !== this.profile.degradeLevel
      ) {
        this.profile = next;
        this.emit();
      }
    };

    const unsubEngine = subscribeRenderEngine(refreshProfile);
    this.cleanupFns.push(unsubEngine);

    const conn = (navigator as NavigatorWithHints).connection;
    if (conn?.addEventListener) {
      conn.addEventListener('change', refreshProfile);
      this.cleanupFns.push(() => conn.removeEventListener?.('change', refreshProfile));
    }

    const motionMq = window.matchMedia?.('(prefers-reduced-motion: reduce)');
    const transMq = window.matchMedia?.('(prefers-reduced-transparency: reduce)');
    motionMq?.addEventListener?.('change', refreshProfile);
    transMq?.addEventListener?.('change', refreshProfile);
    this.cleanupFns.push(() => {
      motionMq?.removeEventListener?.('change', refreshProfile);
      transMq?.removeEventListener?.('change', refreshProfile);
    });

    if (typeof PerformanceObserver !== 'undefined') {
      const supported = Array.isArray(PerformanceObserver.supportedEntryTypes)
        ? PerformanceObserver.supportedEntryTypes
        : [];

      const attachObserver = (type: string, handler: (entries: PerformanceEntry[]) => void) => {
        if (!supported.includes(type)) return;
        try {
          const po = new PerformanceObserver((list) => handler(list.getEntries()));
          po.observe({ type, buffered: true });
          this.cleanupFns.push(() => po.disconnect());
        } catch {
          /* ignore unsupported observer options */
        }
      };

      attachObserver('longtask', (entries) => {
        if (entries.length === 0) return;
        this.longTasks += entries.length;
        this.emit();
      });

      attachObserver('layout-shift', (entries) => {
        let delta = 0;
        for (const entry of entries) {
          const ls = entry as PerformanceEntry & { value?: number; hadRecentInput?: boolean };
          if (!ls.hadRecentInput && typeof ls.value === 'number' && Number.isFinite(ls.value)) {
            delta += ls.value;
          }
        }
        if (delta > 0) {
          this.clsScore += delta;
          this.emit();
        }
      });

      attachObserver('largest-contentful-paint', (entries) => {
        const last = entries[entries.length - 1];
        if (last && Number.isFinite(last.startTime)) {
          this.lcpMs = last.startTime;
          this.emit();
        }
      });
    }

    // Expose read/control bridge for Chrome DevTools MCP & automated audits
    const win = window as Window & { __SF_HYDRATION__?: Record<string, unknown> };
    win.__SF_HYDRATION__ = {
      version: '2.0',
      getSnapshot: () => this.getSnapshot(),
      getHistory: () => this.getHistory(),
      getElements: () => this.getElements(),
      getProfile: () => this.profile,
      setTierOverride: (mode: HydrationTierOverride) => this.setTierOverride(mode),
      hydrateAll: () => this.hydrateAll(),
    };
    this.cleanupFns.push(() => {
      if (win.__SF_HYDRATION__) delete win.__SF_HYDRATION__;
    });

    return () => {
      while (this.cleanupFns.length) {
        const fn = this.cleanupFns.pop();
        try {
          fn?.();
        } catch {
          /* ignore cleanup errors */
        }
      }
      this.observersStarted = false;
    };
  }

  setTierOverride(mode: HydrationTierOverride) {
    if (mode !== 'auto' && mode !== 'ultra' && mode !== 'balanced' && mode !== 'saver') return;
    this.tierOverride = mode;
    try {
      window.localStorage.setItem(TIER_STORAGE_KEY, mode);
    } catch {
      /* ignore storage errors */
    }
    this.emit();
  }

  activateRoute(nextRoute: string): number {
    const clean = nextRoute || '/';
    if (this.route === clean && this.generation > 0) return this.generation;
    if (this.generation > 0) {
      const prev = this.buildSnapshot();
      this.history.unshift({
        route: prev.route,
        phase: prev.phase,
        tier: prev.tier,
        elapsedMs: prev.elapsedMs,
        idleElapsedMs: prev.idleElapsedMs,
        count: prev.hydratedElements,
        longTasks: prev.longTasks,
      });
      if (this.history.length > MAX_ROUTES_HISTORY) this.history.length = MAX_ROUTES_HISTORY;
    }
    this.route = clean;
    this.generation += 1;
    this.elements.clear();
    this.promoteCallbacks.clear();
    this.longTasks = 0;
    this.routeStartedAt = this.now();
    this.shellHydratedAt = this.routeStartedAt;
    this.interactiveAt = null;
    this.idleCompleteAt = null;
    this.phase = 'shell-hydrated';
    this.profile = detectDeviceProfile();
    this.emit();
    return this.generation;
  }

  registerElement(
    id: string,
    priority: HydrationPriority,
    route = this.route,
    onPromote?: () => void,
  ): string {
    const key = `${route}::${id}`;
    if (onPromote) this.promoteCallbacks.set(key, onPromote);
    if (!this.elements.has(key)) {
      this.elements.set(key, {
        id,
        route,
        priority,
        hydrated: false,
        promotedByUser: false,
        registeredAt: this.now(),
        hydratedAt: null,
      });
      this.emit();
    }
    return key;
  }

  /** Immediately promote a queued element to hydrated on hover, focus, or touch. */
  promoteElement(id: string, route = this.route) {
    const key = `${route}::${id}`;
    const existing = this.elements.get(key);
    if (existing?.hydrated) return;
    const cb = this.promoteCallbacks.get(key);
    if (cb) {
      this.promoteCallbacks.delete(key);
      cb();
    }
    if (existing) {
      existing.promotedByUser = true;
      existing.hydrated = true;
      existing.hydratedAt = this.now();
      this.recomputePhase();
      this.emit();
    }
  }

  /** Force-hydrate every queued element on the active route (e.g. before print/PDF). */
  hydrateAll() {
    for (const [key, cb] of [...this.promoteCallbacks.entries()]) {
      if (key.startsWith(`${this.route}::`)) {
        this.promoteCallbacks.delete(key);
        cb();
      }
    }
    const ts = this.now();
    let changed = false;
    for (const entry of this.elements.values()) {
      if (entry.route === this.route && !entry.hydrated) {
        entry.hydrated = true;
        entry.hydratedAt = ts;
        changed = true;
      }
    }
    if (changed) {
      this.recomputePhase();
      this.emit();
    }
  }

  markElementHydrated(id: string, route = this.route) {
    const key = `${route}::${id}`;
    this.promoteCallbacks.delete(key);
    const existing = this.elements.get(key);
    if (!existing) {
      const ts = this.now();
      this.elements.set(key, {
        id,
        route,
        priority: 'critical',
        hydrated: true,
        promotedByUser: false,
        registeredAt: ts,
        hydratedAt: ts,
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
    this.promoteCallbacks.delete(key);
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
    if (this.idleCompleteAt === null) this.idleCompleteAt = this.now();
    this.phase = 'idle-complete';
    this.emit();
  }

  getSnapshot = (): HydrationSnapshot => this.snapshotCache;

  getHistory = (): RouteHistoryEntry[] => this.history;

  getElements = (): ElementHydrationEntry[] => {
    const list: ElementHydrationEntry[] = [];
    for (const e of this.elements.values()) {
      if (e.route === this.route) list.push(e);
    }
    return list;
  };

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
  tier: 'ultra',
  tierOverride: 'auto',
  budgets: TIER_BUDGETS.ultra,
  profile: DEFAULT_PROFILE,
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
  idleElapsedMs: null,
  longTasks: 0,
  clsScore: 0,
  lcpMs: null,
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
 * Coordinates per-element dynamic hydration inside MultiPageHydrationEngine:
 * - `critical`: hydrates immediately via microtask/mount.
 * - `above-fold`: schedules on the next animation frame.
 * - `viewport`: observes intersection with dynamic tier-aware `rootMargin`.
 * - `idle`: defers to `requestIdleCallback` with dynamic tier-aware timeout.
 * Hovering, focusing, or touching a queued boundary promotes it immediately.
 */
export function useElementHydration(
  elementId: string,
  priority: HydrationPriority = 'viewport',
  hostRef?: RefObject<HTMLElement | null>,
): {
  ready: boolean;
  status: 'ssr' | 'queued' | 'hydrated';
  tier: HydrationTier;
  enableMotion: boolean;
  promote: () => void;
} {
  const globalHydrated = useHydrated();
  const snap = useHydrationSnapshot();
  const [ready, setReady] = useState(false);
  const routeRef = useRef<string>('');

  useEffect(() => {
    if (!globalHydrated) return;
    const activeSnap = hydrationEngine.getSnapshot();
    const activeRoute = activeSnap.route;
    const budgets = activeSnap.budgets;
    routeRef.current = activeRoute;

    let disposed = false;
    const complete = () => {
      if (disposed) return;
      setReady(true);
      hydrationEngine.markElementHydrated(elementId, activeRoute);
    };

    hydrationEngine.registerElement(elementId, priority, activeRoute, () => {
      if (!disposed) setReady(true);
    });

    if (priority === 'critical') {
      queueMicrotask(complete);
      return () => {
        disposed = true;
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }

    if (priority === 'above-fold') {
      const raf = requestAnimationFrame(() => {
        if (budgets.staggerMs > 0) {
          const t = window.setTimeout(complete, budgets.staggerMs);
          return () => window.clearTimeout(t);
        }
        complete();
      });
      return () => {
        disposed = true;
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
        const id = win.requestIdleCallback(complete, { timeout: budgets.idleTimeoutMs });
        return () => {
          disposed = true;
          win.cancelIdleCallback?.(id);
          hydrationEngine.unregisterElement(elementId, activeRoute);
        };
      }
      const t = window.setTimeout(complete, Math.min(260, budgets.idleTimeoutMs));
      return () => {
        disposed = true;
        window.clearTimeout(t);
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }

    // priority === 'viewport'
    const el = hostRef?.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      complete();
      return () => {
        disposed = true;
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          io.disconnect();
          complete();
        }
      },
      { rootMargin: budgets.rootMargin },
    );
    io.observe(el);
    return () => {
      disposed = true;
      io.disconnect();
      hydrationEngine.unregisterElement(elementId, activeRoute);
    };
  }, [globalHydrated, elementId, priority, hostRef]);

  const promote = () => {
    if (!ready && globalHydrated) {
      hydrationEngine.promoteElement(elementId, routeRef.current || hydrationEngine.getSnapshot().route);
    }
  };

  if (!globalHydrated) {
    return { ready: false, status: 'ssr', tier: snap.tier, enableMotion: false, promote };
  }
  return {
    ready,
    status: ready ? 'hydrated' : 'queued',
    tier: snap.tier,
    enableMotion: snap.budgets.enableRevealMotion,
    promote,
  };
}
