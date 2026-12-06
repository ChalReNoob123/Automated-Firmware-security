'use client';
import { useEffect, useState } from 'react';

/**
 * SSR-safe reduced-motion preference hook.
 * Always returns `false` during SSR and the initial client hydration pass so
 * server markup matches the client virtual DOM byte-for-byte, then syncs with
 * `(prefers-reduced-motion: reduce)` after mount and tracks live changes.
 */
export function useSafeReducedMotion(): boolean {
  const [reduced, setReduced] = useState(false);

  useEffect(() => {
    if (typeof window === 'undefined' || typeof window.matchMedia !== 'function') return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const sync = () => setReduced(mq.matches);
    sync();
    if (typeof mq.addEventListener === 'function') {
      mq.addEventListener('change', sync);
      return () => mq.removeEventListener('change', sync);
    }
    mq.addListener?.(sync);
    return () => mq.removeListener?.(sync);
  }, []);

  return reduced;
}
