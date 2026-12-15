'use client';
import { useEffect, useRef, useState } from 'react';
import { getAllCacheStats, type CacheStats } from './cacheMemory';

export const MAX_SAMPLES = 120;
export const TELEMETRY_CADENCE_MS = 250; // 4Hz UI state updates

export type FrameTelemetrySnapshot = {
  fps: number;
  frameTimeMs: {
    p50: number;
    p95: number;
  };
  droppedFrames: number;
  heapUsedMb: number | null;
  heapLimitMb: number | null;
  cacheStats: CacheStats[];
};

export type FrameRingBuffer = {
  samples: Float64Array;
  scratch: Float64Array;
  capacity: number;
  head: number;
  count: number;
  droppedFrames: number;
  highRefresh: boolean;
};

export function createFrameBuffer(capacity = MAX_SAMPLES): FrameRingBuffer {
  const safeCap = Math.max(8, Math.floor(capacity));
  return {
    samples: new Float64Array(safeCap),
    scratch: new Float64Array(safeCap),
    capacity: safeCap,
    head: 0,
    count: 0,
    droppedFrames: 0,
    highRefresh: false,
  };
}

/**
 * Records one frame delta (ms) into a pre-allocated circular buffer with zero
 * heap/array allocations per frame.
 */
export function pushFrameSample(buf: FrameRingBuffer, deltaMs: number): void {
  if (!Number.isFinite(deltaMs) || deltaMs <= 0) return;
  // Guard against synthetic timer jumps right after focus/sleep.
  const clamped = Math.min(deltaMs, 500);
  buf.samples[buf.head] = clamped;
  buf.head = (buf.head + 1) % buf.capacity;
  if (buf.count < buf.capacity) {
    buf.count += 1;
  }
  const dropThresholdMs = buf.highRefresh ? 9.5 : 16.7;
  if (clamped > dropThresholdMs) {
    buf.droppedFrames += 1;
  }
}

export function computeFrameStats(buf: FrameRingBuffer): {
  fps: number;
  p50: number;
  p95: number;
  droppedFrames: number;
} {
  const n = buf.count;
  if (n === 0) {
    return { fps: 0, p50: 0, p95: 0, droppedFrames: buf.droppedFrames };
  }
  let sum = 0;
  for (let i = 0; i < n; i += 1) {
    const v = buf.samples[i];
    buf.scratch[i] = v;
    sum += v;
  }
  const view = buf.scratch.subarray(0, n);
  view.sort();

  const p50Idx = Math.min(n - 1, Math.floor(n * 0.5));
  const p95Idx = Math.min(n - 1, Math.floor(n * 0.95));
  const p50 = Math.round(view[p50Idx] * 10) / 10;
  const p95 = Math.round(view[p95Idx] * 10) / 10;
  if (n >= 10) {
    buf.highRefresh = p50 <= 10.5;
  }
  const avg = sum / n;
  const rawFps = avg > 0 ? 1000 / avg : 0;
  const fps = Math.min(240, Math.max(0, Math.round(rawFps)));
  return { fps, p50, p95, droppedFrames: buf.droppedFrames };
}

function readHeapMemory(): { heapUsedMb: number | null; heapLimitMb: number | null } {
  if (typeof performance === 'undefined') {
    return { heapUsedMb: null, heapLimitMb: null };
  }
  const perf = performance as Performance & {
    memory?: { usedJSHeapSize?: number; jsHeapSizeLimit?: number };
  };
  const mem = perf.memory;
  if (!mem || typeof mem.usedJSHeapSize !== 'number') {
    return { heapUsedMb: null, heapLimitMb: null };
  }
  const heapUsedMb = Math.round((mem.usedJSHeapSize / (1024 * 1024)) * 10) / 10;
  const heapLimitMb =
    typeof mem.jsHeapSizeLimit === 'number'
      ? Math.round((mem.jsHeapSizeLimit / (1024 * 1024)) * 10) / 10
      : null;
  return { heapUsedMb, heapLimitMb };
}

const INITIAL_SNAPSHOT: FrameTelemetrySnapshot = {
  fps: 0,
  frameTimeMs: { p50: 0, p95: 0 },
  droppedFrames: 0,
  heapUsedMb: null,
  heapLimitMb: null,
  cacheStats: [],
};

/**
 * 120 FPS & Bounded Memory Telemetry Hook.
 * - Uses a fixed-size 120-sample circular Float64Array buffer (zero allocation per frame).
 * - Emits React state updates at 4Hz (250ms) so telemetry observation never harms pacing.
 * - Automatically pauses on `visibilityState !== 'visible'` or `!enabled` and resets `lastTs = null`
 *   on resume so background tab-switching never spikes `p95` or `droppedFrames`.
 */
export function useFrameTelemetry(enabled: boolean): FrameTelemetrySnapshot {
  const [snapshot, setSnapshot] = useState<FrameTelemetrySnapshot>(INITIAL_SNAPSHOT);
  const bufferRef = useRef<FrameRingBuffer | null>(null);
  if (!bufferRef.current) {
    bufferRef.current = createFrameBuffer(MAX_SAMPLES);
  }

  useEffect(() => {
    if (!enabled || typeof window === 'undefined' || typeof document === 'undefined') {
      return;
    }

    const buf = bufferRef.current!;
    let rafId = 0;
    let timerId = 0;
    let lastTs: number | null = null;
    let active = true;

    const publish = () => {
      if (!active) return;
      const stats = computeFrameStats(buf);
      const { heapUsedMb, heapLimitMb } = readHeapMemory();
      setSnapshot({
        fps: stats.fps,
        frameTimeMs: { p50: stats.p50, p95: stats.p95 },
        droppedFrames: stats.droppedFrames,
        heapUsedMb,
        heapLimitMb,
        cacheStats: getAllCacheStats(),
      });
    };

    const tick = (ts: number) => {
      rafId = 0;
      if (!active || document.visibilityState !== 'visible') {
        lastTs = null;
        return;
      }
      if (lastTs !== null) {
        pushFrameSample(buf, ts - lastTs);
      }
      lastTs = ts;
      rafId = requestAnimationFrame(tick);
    };

    const start = () => {
      if (!active || document.visibilityState !== 'visible') return;
      lastTs = null;
      if (!rafId) {
        rafId = requestAnimationFrame(tick);
      }
      if (!timerId) {
        publish();
        timerId = window.setInterval(publish, TELEMETRY_CADENCE_MS);
      }
    };

    const stop = () => {
      lastTs = null;
      if (rafId) {
        cancelAnimationFrame(rafId);
        rafId = 0;
      }
      if (timerId) {
        window.clearInterval(timerId);
        timerId = 0;
      }
    };

    const onVisibilityChange = () => {
      lastTs = null;
      if (document.visibilityState === 'visible') {
        start();
      } else {
        stop();
      }
    };

    document.addEventListener('visibilitychange', onVisibilityChange);
    start();

    return () => {
      active = false;
      document.removeEventListener('visibilitychange', onVisibilityChange);
      stop();
    };
  }, [enabled]);

  return snapshot;
}
