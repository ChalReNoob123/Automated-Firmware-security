'use client';
import { useSyncExternalStore } from 'react';

// Opening-sequence boot gate. The once-per-session landing preloader runs at
// the same moment as hydration; booting WebGL (PMREM environment bake, shader
// compile, post-processing targets) underneath it is the most expensive task
// on the page and makes the calibration counter / slide-away animation stutter.
//
// The preloader holds the gate before its first paint and releases it once its
// exit animation has finished. On repeat visits (no preloader) or
// prefers-reduced-motion the gate is already open, so the scene mounts
// immediately as before. Server snapshot = open: StoryStage only mounts the
// scene after `useHydrated()`, so no SSR work changes.
let waiting = false;
const listeners = new Set<() => void>();
const notify = () => {
  for (const listener of listeners) listener();
};

export const preloaderGate = {
  hold(): void {
    if (waiting) return;
    waiting = true;
    notify();
  },
  release(): void {
    if (!waiting) return;
    waiting = false;
    notify();
  },
  isWaiting(): boolean {
    return waiting;
  },
};

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => {
    listeners.delete(listener);
  };
}

const getSnapshot = () => !waiting;
const getServerSnapshot = () => true;

/** True when the heavy landing WebGL scene is allowed to mount. */
export function useStorySceneAllowed(): boolean {
  return useSyncExternalStore(subscribe, getSnapshot, getServerSnapshot);
}
