'use client';
import { useSyncExternalStore } from 'react';

// Adaptive Multi-Engine Rendering Coordinator.
// Probes available browser graphics backends in priority order
//   webgl2 -> webgl -> canvas2d -> static
// detects software rasterizers (SwiftShader/llvmpipe), tracks sustained frame
// budget pressure with hysteresis so transient spikes never thrash quality,
// and gracefully falls back across engines on WebGL context loss.

export type RenderBackend = 'webgl2' | 'webgl' | 'canvas2d' | 'static';
export type RenderHealth = 'optimal' | 'degraded' | 'fallback';

export type RenderEngineSnapshot = {
  preferredBackend: RenderBackend;
  activeBackend: RenderBackend;
  health: RenderHealth;
  softwareRasterizer: boolean;
  rendererLabel: string;
  degradeLevel: number; // 0 = full, 1 = reduced fx, 2 = low particle/fps, 3 = static safe mode
  contextLosses: number;
  targetFrameMs: number;
  lastFrameMs: number;
  emaFrameMs: number;
};

const MAX_DEGRADE_LEVEL = 3;
const DEGRADE_EMA_MS = 28; // sustained >28ms (~<35fps) triggers step-down
const RECOVER_EMA_MS = 12; // sustained <12ms (~>80fps) allows step-up
const DEGRADE_HOLD_SAMPLES = 24;
const RECOVER_HOLD_SAMPLES = 90;

const SERVER_SNAPSHOT: RenderEngineSnapshot = {
  preferredBackend: 'canvas2d',
  activeBackend: 'canvas2d',
  health: 'optimal',
  softwareRasterizer: false,
  rendererLabel: 'ssr-deferred',
  degradeLevel: 0,
  contextLosses: 0,
  targetFrameMs: 8.3,
  lastFrameMs: 0,
  emaFrameMs: 0,
};

let probed = false;
let state: RenderEngineSnapshot = { ...SERVER_SNAPSHOT };
let slowStreak = 0;
let fastStreak = 0;
const listeners = new Set<() => void>();

function emit() {
  for (const fn of listeners) fn();
}

function isSoftwareRenderer(label: string): boolean {
  return /swiftshader|llvmpipe|software|mesa offscreen|microsoft basic render/i.test(label);
}

export function probeRenderCapabilities(): RenderEngineSnapshot {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return SERVER_SNAPSHOT;
  }
  let preferredBackend: RenderBackend = 'static';
  let rendererLabel = 'none';
  let softwareRasterizer = false;

  try {
    const c = document.createElement('canvas');
    const gl2 = c.getContext('webgl2', { antialias: false, powerPreference: 'high-performance', failIfMajorPerformanceCaveat: false });
    const gl = gl2 ?? c.getContext('webgl', { antialias: false, failIfMajorPerformanceCaveat: false });
    if (gl) {
      preferredBackend = gl2 ? 'webgl2' : 'webgl';
      const dbg = gl.getExtension('WEBGL_debug_renderer_info');
      if (dbg) {
        const raw = gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL);
        if (typeof raw === 'string' && raw.trim()) rendererLabel = raw.trim();
      } else {
        const raw = gl.getParameter(gl.RENDERER);
        if (typeof raw === 'string' && raw.trim()) rendererLabel = raw.trim();
      }
      softwareRasterizer = isSoftwareRenderer(rendererLabel);
      // Release probe context promptly so we never hoard scarce GPU slots.
      gl.getExtension('WEBGL_lose_context')?.loseContext();
    } else if (c.getContext('2d')) {
      preferredBackend = 'canvas2d';
      rendererLabel = 'Canvas2D';
    }
  } catch {
    preferredBackend = 'canvas2d';
    rendererLabel = 'Canvas2D-fallback';
  }

  const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches ?? false;
  const activeBackend: RenderBackend = reduced ? 'static' : softwareRasterizer && preferredBackend.startsWith('webgl') ? 'canvas2d' : preferredBackend;
  const degradeLevel: number = reduced ? MAX_DEGRADE_LEVEL : softwareRasterizer ? 2 : 0;

  state = {
    preferredBackend,
    activeBackend,
    health: reduced || softwareRasterizer ? 'fallback' : 'optimal',
    softwareRasterizer,
    rendererLabel,
    degradeLevel,
    contextLosses: state.contextLosses,
    targetFrameMs: degradeLevel === 0 ? 8.3 : degradeLevel === 1 ? 16.6 : 33.3,
    lastFrameMs: state.lastFrameMs,
    emaFrameMs: state.emaFrameMs,
  };
  probed = true;
  return state;
}

export function getRenderEngineSnapshot(): RenderEngineSnapshot {
  if (!probed && typeof window !== 'undefined') {
    probeRenderCapabilities();
  }
  return state;
}

/**
 * Pure frame-budget transition helper (also exported for unit testing).
 */
export function recordEngineFrameSample(frameMs: number): RenderEngineSnapshot {
  if (!Number.isFinite(frameMs) || frameMs <= 0) return state;
  const clamped = Math.min(frameMs, 250);
  const ema = state.emaFrameMs === 0 ? clamped : state.emaFrameMs * 0.88 + clamped * 0.12;
  let changed = false;
  let nextLevel = state.degradeLevel;
  let nextBackend = state.activeBackend;
  let nextHealth = state.health;

  if (ema > DEGRADE_EMA_MS) {
    slowStreak += 1;
    fastStreak = 0;
    if (slowStreak >= DEGRADE_HOLD_SAMPLES && nextLevel < MAX_DEGRADE_LEVEL) {
      slowStreak = 0;
      nextLevel += 1;
      changed = true;
    }
  } else if (ema < RECOVER_EMA_MS) {
    fastStreak += 1;
    slowStreak = 0;
    if (fastStreak >= RECOVER_HOLD_SAMPLES && nextLevel > 0 && !state.softwareRasterizer) {
      fastStreak = 0;
      nextLevel -= 1;
      changed = true;
    }
  } else {
    slowStreak = Math.max(0, slowStreak - 1);
    fastStreak = Math.max(0, fastStreak - 1);
  }

  if (changed) {
    if (nextLevel >= MAX_DEGRADE_LEVEL) {
      nextBackend = 'static';
      nextHealth = 'fallback';
    } else if (nextLevel >= 2) {
      nextBackend = 'canvas2d';
      nextHealth = 'fallback';
    } else if (nextLevel === 1) {
      nextBackend = state.preferredBackend === 'webgl2' ? 'webgl' : state.preferredBackend;
      nextHealth = 'degraded';
    } else {
      nextBackend = state.preferredBackend;
      nextHealth = 'optimal';
    }
    state = {
      ...state,
      activeBackend: nextBackend,
      health: nextHealth,
      degradeLevel: nextLevel,
      targetFrameMs: nextLevel === 0 ? 8.3 : nextLevel === 1 ? 16.6 : 33.3,
      lastFrameMs: Math.round(clamped * 10) / 10,
      emaFrameMs: Math.round(ema * 10) / 10,
    };
    emit();
  } else {
    state = {
      ...state,
      lastFrameMs: Math.round(clamped * 10) / 10,
      emaFrameMs: Math.round(ema * 10) / 10,
    };
  }
  return state;
}

export function reportWebGLContextLoss(): RenderEngineSnapshot {
  const nextLosses = state.contextLosses + 1;
  const nextBackend: RenderBackend =
    nextLosses >= 2 ? 'static' : state.activeBackend === 'webgl2' ? 'webgl' : 'canvas2d';
  state = {
    ...state,
    contextLosses: nextLosses,
    activeBackend: nextBackend,
    degradeLevel: Math.max(state.degradeLevel, nextLosses >= 2 ? MAX_DEGRADE_LEVEL : 2),
    health: 'fallback',
    targetFrameMs: nextLosses >= 2 ? 33.3 : 16.6,
  };
  emit();
  return state;
}

export function reportWebGLContextRestore(): RenderEngineSnapshot {
  if (state.softwareRasterizer) return state;
  state = {
    ...state,
    activeBackend: state.preferredBackend,
    degradeLevel: Math.max(0, state.degradeLevel - 1),
    health: state.degradeLevel > 1 ? 'degraded' : 'optimal',
  };
  emit();
  return state;
}

export function resetRenderEngineForTest(): void {
  probed = false;
  slowStreak = 0;
  fastStreak = 0;
  state = { ...SERVER_SNAPSHOT };
  emit();
}

export function subscribeRenderEngine(cb: () => void): () => void {
  listeners.add(cb);
  return () => {
    listeners.delete(cb);
  };
}

export function useRenderEngine(): RenderEngineSnapshot {
  return useSyncExternalStore(
    subscribeRenderEngine,
    getRenderEngineSnapshot,
    () => SERVER_SNAPSHOT,
  );
}
