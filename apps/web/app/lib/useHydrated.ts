'use client';
import { useSyncExternalStore } from 'react';

const subscribeNoop = () => () => {};
const getClientSnapshot = () => true;
const getServerSnapshot = () => false;

/**
 * React 18/19 authoritative SSR-to-client hydration signal backed by `useSyncExternalStore`.
 * Guarantees `false` on both SSR and the initial client hydration pass (zero mismatch),
 * then flips synchronously to `true` right after hydration without an effect paint stall.
 */
export function useHydrated(): boolean {
  return useSyncExternalStore(subscribeNoop, getClientSnapshot, getServerSnapshot);
}
