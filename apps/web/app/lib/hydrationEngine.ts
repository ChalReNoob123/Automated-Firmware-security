'use client';
import { useEffect, useRef, useState, useSyncExternalStore, type RefObject } from 'react';
import { useHydrated } from './useHydrated';
import { getRenderEngineSnapshot, subscribeRenderEngine } from './renderEngine';

export type HydrationPriority = 'critical' | 'above-fold' | 'viewport' | 'idle';
export type RouteHydrationPhase = 'ssr' | 'shell-hydrated' | 'interactive' | 'idle-complete';
export type HydrationTier = 'ultra' | 'balanced' | 'saver';
export type HydrationTierOverride = 'auto' | HydrationTier;
export type HydrationGrade = 'A+' | 'A' | 'B' | 'C' | 'D';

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
  maxPerFrame: number;
  enableRevealMotion: boolean;
  particleCount: number;
  glassBlurPx: number;
  glassSaturate: number;
  revealDurationMs: number;
};

export type HydrationScoreResult = {
  score: number;
  grade: HydrationGrade;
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
  warm: boolean;
  grade: HydrationGrade;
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
  waveQueueDepth: number;
  scrollingFast: boolean;
  warmRouteHit: boolean;
  warmRoutesCount: number;
  hydrationRatio: number;
  elapsedMs: number;
  idleElapsedMs: number | null;
  longTasks: number;
  clsScore: number;
  lcpMs: number | null;
  inpMs: number | null;
  score: number;
  grade: HydrationGrade;
};

const MAX_ROUTES_HISTORY = 12;
const MAX_WARM_ROUTES = 24;
const TIER_STORAGE_KEY = 'sf_hydration_tier_v2';
const FAST_SCROLL_PX_PER_SEC = 2200;

const TIER_BUDGETS: Record<HydrationTier, HydrationBudgets> = {
  ultra: {
    rootMargin: '260px 0px',
    idleTimeoutMs: 220,
    staggerMs: 0,
    maxPerFrame: 4,
    enableRevealMotion: true,
    particleCount: 84,
    glassBlurPx: 14,
    glassSaturate: 1.28,
    revealDurationMs: 220,
  },
  balanced: {
    rootMargin: '140px 0px',
    idleTimeoutMs: 420,
    staggerMs: 24,
    maxPerFrame: 2,
    enableRevealMotion: true,
    particleCount: 56,
    glassBlurPx: 10,
    glassSaturate: 1.2,
    revealDurationMs: 160,
  },
  saver: {
    rootMargin: '60px 0px',
    idleTimeoutMs: 850,
    staggerMs: 48,
    maxPerFrame: 1,
    enableRevealMotion: false,
    particleCount: 28,
    glassBlurPx: 6,
    glassSaturate: 1.08,
    revealDurationMs: 0,
  },
};

export function getBudgetsForTier(tier: HydrationTier): HydrationBudgets {
  return TIER_BUDGETS[tier];
}

/**
 * Pure hydration score calculator (0-100 + letter grade).
 * Weights interactive speed, CLS, INP, LCP, and main-thread long tasks.
 */
export function computeHydrationScore(metrics: {
  elapsedMs: number;
  clsScore: number;
  lcpMs: number | null;
  inpMs: number | null;
  longTasks: number;
}): HydrationScoreResult {
  let score = 100;

  if (metrics.elapsedMs > 250) score -= 24;
  else if (metrics.elapsedMs > 120) score -= 14;
  else if (metrics.elapsedMs > 60) score -= 6;
  else if (metrics.elapsedMs > 30) score -= 2;

  if (metrics.clsScore > 0.25) score -= 26;
  else if (metrics.clsScore > 0.1) score -= 14;
  else if (metrics.clsScore > 0.05) score -= 5;

  if (metrics.lcpMs !== null) {
    if (metrics.lcpMs > 4000) score -= 18;
    else if (metrics.lcpMs > 2500) score -= 10;
    else if (metrics.lcpMs > 1800) score -= 4;
  }

  if (metrics.inpMs !== null) {
    if (metrics.inpMs > 500) score -= 20;
    else if (metrics.inpMs > 200) score -= 10;
    else if (metrics.inpMs > 100) score -= 4;
  }

  if (metrics.longTasks >= 5) score -= 16;
  else if (metrics.longTasks >= 3) score -= 9;
  else if (metrics.longTasks >= 1) score -= 3;

  const clamped = Math.max(0, Math.min(100, Math.round(score)));
  const grade: HydrationGrade =
    clamped >= 94 ? 'A+' : clamped >= 85 ? 'A' : clamped >= 72 ? 'B' : clamped >= 55 ? 'C' : 'D';
  return { score: clamped, grade };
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

function applyRootCssTokens(tier: HydrationTier, budgets: HydrationBudgets) {
  if (typeof document === 'undefined') return;
  const root = document.documentElement;
  root.dataset.sfHydrationTier = tier;
  root.style.setProperty('--sf-hydration-blur', `${budgets.glassBlurPx}px`);
  root.style.setProperty('--sf-hydration-saturate', String(budgets.glassSaturate));
  root.style.setProperty('--sf-hydration-duration', `${budgets.revealDurationMs}ms`);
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
  private inpMs: number | null = null;
  private scrollingFast = false;
  private warmRouteHit = false;
  private warmRoutes = new Set<string>();
  private elements = new Map<string, ElementHydrationEntry>();
  private history: RouteHistoryEntry[] = [];
  private listeners = new Set<() => void>();
  private promoteCallbacks = new Map<string, () => void>();
  private waveQueue: { key: string; fn: () => void }[] = [];
  private waveRaf = 0;
  private scrollSettleTimer = 0;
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
    const next = this.buildSnapshot();
    this.snapshotCache = next;
    applyRootCssTokens(next.tier, next.budgets);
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
    const clsRounded = Math.round(this.clsScore * 1000) / 1000;
    const lcpRounded = this.lcpMs !== null ? Math.round(this.lcpMs) : null;
    const inpRounded = this.inpMs !== null ? Math.round(this.inpMs) : null;
    const { score, grade } = computeHydrationScore({
      elapsedMs,
      clsScore: clsRounded,
      lcpMs: lcpRounded,
      inpMs: inpRounded,
      longTasks: this.longTasks,
    });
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
      waveQueueDepth: this.waveQueue.length,
      scrollingFast: this.scrollingFast,
      warmRouteHit: this.warmRouteHit,
      warmRoutesCount: this.warmRoutes.size,
      hydrationRatio: total > 0 ? hydrated / total : this.phase === 'ssr' ? 0 : 1,
      elapsedMs,
      idleElapsedMs,
      longTasks: this.longTasks,
      clsScore: clsRounded,
      lcpMs: lcpRounded,
      inpMs: inpRounded,
      score,
      grade,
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

  private flushWaveQueue = () => {
    this.waveRaf = 0;
    if (this.waveQueue.length === 0) return;
    if (this.scrollingFast) return;
    const maxBatch = this.snapshotCache.budgets.maxPerFrame;
    const batch = this.waveQueue.splice(0, maxBatch);
    for (const item of batch) {
      item.fn();
    }
    if (this.waveQueue.length > 0 && typeof requestAnimationFrame === 'function') {
      this.waveRaf = requestAnimationFrame(this.flushWaveQueue);
    }
  };

  /**
   * Enqueues a non-critical hydration task into the frame-budgeted wave queue.
   * Respects scroll-velocity throttling so rapid flinging never drops frames.
   */
  scheduleWave(key: string, fn: () => void) {
    if (this.waveQueue.some((item) => item.key === key)) return;
    this.waveQueue.push({ key, fn });
    if (!this.scrollingFast && !this.waveRaf && typeof requestAnimationFrame === 'function') {
      this.waveRaf = requestAnimationFrame(this.flushWaveQueue);
    }
  }

  cancelWave(key: string) {
    const idx = this.waveQueue.findIndex((item) => item.key === key);
    if (idx >= 0) this.waveQueue.splice(idx, 1);
  }

  /**
   * Marks a destination route as pre-warmed (called on nav hover/focus intent).
   */
  prefetchRoute(href: string) {
    if (!href || !href.startsWith('/')) return;
    const clean = href.split('?')[0].split('#')[0] || '/';
    if (this.warmRoutes.has(clean)) return;
    if (this.warmRoutes.size >= MAX_WARM_ROUTES) {
      const oldest = this.warmRoutes.values().next().value;
      if (oldest) this.warmRoutes.delete(oldest);
    }
    this.warmRoutes.add(clean);
    this.emit();
  }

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

    // Scroll-velocity detector: gates non-critical mounts during rapid flinging
    let lastScrollY = window.scrollY;
    let lastScrollTs = this.now();
    const onScroll = () => {
      const ts = this.now();
      const dt = Math.max(16, ts - lastScrollTs);
      const dy = Math.abs(window.scrollY - lastScrollY);
      const vel = (dy / dt) * 1000;
      lastScrollY = window.scrollY;
      lastScrollTs = ts;
      if (vel > FAST_SCROLL_PX_PER_SEC && !this.scrollingFast) {
        this.scrollingFast = true;
      }
      if (this.scrollSettleTimer) window.clearTimeout(this.scrollSettleTimer);
      this.scrollSettleTimer = window.setTimeout(() => {
        this.scrollingFast = false;
        if (this.waveQueue.length > 0 && !this.waveRaf) {
          this.waveRaf = requestAnimationFrame(this.flushWaveQueue);
        }
      }, 120);
    };
    window.addEventListener('scroll', onScroll, { passive: true });
    this.cleanupFns.push(() => {
      window.removeEventListener('scroll', onScroll);
      if (this.scrollSettleTimer) window.clearTimeout(this.scrollSettleTimer);
      if (this.waveRaf) cancelAnimationFrame(this.waveRaf);
    });

    // Predictive pre-warm on link hover/focus across the entire shell
    const onIntent = (e: Event) => {
      const target = e.target as HTMLElement | null;
      const link = target?.closest?.('a[href]') as HTMLAnchorElement | null;
      if (!link) return;
      const href = link.getAttribute('href');
      if (href && href.startsWith('/')) this.prefetchRoute(href);
    };
    document.addEventListener('pointerenter', onIntent, { capture: true, passive: true });
    document.addEventListener('focusin', onIntent, { passive: true });
    this.cleanupFns.push(() => {
      document.removeEventListener('pointerenter', onIntent, { capture: true });
      document.removeEventListener('focusin', onIntent);
    });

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

      const attachObserver = (type: string, opts: PerformanceObserverInit, handler: (entries: PerformanceEntry[]) => void) => {
        if (!supported.includes(type)) return;
        try {
          const po = new PerformanceObserver((list) => handler(list.getEntries()));
          po.observe(opts);
          this.cleanupFns.push(() => po.disconnect());
        } catch {
          /* ignore unsupported observer options */
        }
      };

      attachObserver('longtask', { type: 'longtask', buffered: true }, (entries) => {
        if (entries.length === 0) return;
        this.longTasks += entries.length;
        this.emit();
      });

      attachObserver('layout-shift', { type: 'layout-shift', buffered: true }, (entries) => {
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

      attachObserver('largest-contentful-paint', { type: 'largest-contentful-paint', buffered: true }, (entries) => {
        const last = entries[entries.length - 1];
        if (last && Number.isFinite(last.startTime)) {
          this.lcpMs = last.startTime;
          this.emit();
        }
      });

      attachObserver('event', { type: 'event', buffered: true, durationThreshold: 40 } as PerformanceObserverInit, (entries) => {
        let worst = this.inpMs ?? 0;
        let changed = false;
        for (const entry of entries) {
          if (Number.isFinite(entry.duration) && entry.duration > worst) {
            worst = entry.duration;
            changed = true;
          }
        }
        if (changed) {
          this.inpMs = worst;
          this.emit();
        }
      });
    }

    // Expose v3.0 MCP / Chrome DevTools bridge
    const win = window as Window & { __SF_HYDRATION__?: Record<string, unknown> };
    win.__SF_HYDRATION__ = {
      version: '3.0',
      getSnapshot: () => this.getSnapshot(),
      getScore: () => ({ score: this.snapshotCache.score, grade: this.snapshotCache.grade }),
      getHistory: () => this.getHistory(),
      getElements: () => this.getElements(),
      getProfile: () => this.profile,
      setTierOverride: (mode: HydrationTierOverride) => this.setTierOverride(mode),
      prefetchRoute: (href: string) => this.prefetchRoute(href),
      hydrateAll: () => this.hydrateAll(),
      exportReport: () => this.exportReport(),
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

  exportReport() {
    return {
      engine: 'SentinelForge Dynamic Hydration Engine v3.0',
      exportedAt: new Date().toISOString(),
      snapshot: this.getSnapshot(),
      elements: this.getElements(),
      history: this.getHistory(),
      warmRoutes: [...this.warmRoutes],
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
        warm: prev.warmRouteHit,
        grade: prev.grade,
      });
      if (this.history.length > MAX_ROUTES_HISTORY) this.history.length = MAX_ROUTES_HISTORY;
    }
    this.route = clean;
    this.warmRouteHit = this.warmRoutes.has(clean);
    this.warmRoutes.add(clean);
    this.generation += 1;
    this.elements.clear();
    this.promoteCallbacks.clear();
    this.waveQueue.length = 0;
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

  promoteElement(id: string, route = this.route) {
    const key = `${route}::${id}`;
    this.cancelWave(key);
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

  hydrateAll() {
    this.waveQueue.length = 0;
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
    this.cancelWave(key);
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
    this.cancelWave(key);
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
  waveQueueDepth: 0,
  scrollingFast: false,
  warmRouteHit: false,
  warmRoutesCount: 0,
  hydrationRatio: 0,
  elapsedMs: 0,
  idleElapsedMs: null,
  longTasks: 0,
  clsScore: 0,
  lcpMs: null,
  inpMs: null,
  score: 100,
  grade: 'A+',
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
 * Coordinates per-element dynamic hydration inside MultiPageHydrationEngine v3:
 * - `critical`: hydrates via microtask.
 * - `above-fold`: schedules on next animation frame with tier stagger.
 * - `viewport`: observes intersection with dynamic `rootMargin` and schedules through
 *   the frame-budgeted wave queue (scroll-velocity gated).
 * - `idle`: defers to `requestIdleCallback` then wave queue.
 * Hovering, focusing, or touching promotes immediately.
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
    const key = `${activeRoute}::${elementId}`;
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
      let innerTimer = 0;
      const raf = requestAnimationFrame(() => {
        if (budgets.staggerMs > 0) {
          innerTimer = window.setTimeout(complete, budgets.staggerMs);
        } else {
          complete();
        }
      });
      return () => {
        disposed = true;
        cancelAnimationFrame(raf);
        if (innerTimer) window.clearTimeout(innerTimer);
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }

    if (priority === 'idle') {
      const win = window as Window & {
        requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
        cancelIdleCallback?: (id: number) => void;
      };
      if (typeof win.requestIdleCallback === 'function') {
        const id = win.requestIdleCallback(() => hydrationEngine.scheduleWave(key, complete), {
          timeout: budgets.idleTimeoutMs,
        });
        return () => {
          disposed = true;
          win.cancelIdleCallback?.(id);
          hydrationEngine.unregisterElement(elementId, activeRoute);
        };
      }
      const t = window.setTimeout(
        () => hydrationEngine.scheduleWave(key, complete),
        Math.min(260, budgets.idleTimeoutMs),
      );
      return () => {
        disposed = true;
        window.clearTimeout(t);
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }

    // priority === 'viewport'
    const el = hostRef?.current;
    if (!el || typeof IntersectionObserver === 'undefined') {
      hydrationEngine.scheduleWave(key, complete);
      return () => {
        disposed = true;
        hydrationEngine.unregisterElement(elementId, activeRoute);
      };
    }
    const io = new IntersectionObserver(
      (entries) => {
        if (entries.some((e) => e.isIntersecting)) {
          io.disconnect();
          hydrationEngine.scheduleWave(key, complete);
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
