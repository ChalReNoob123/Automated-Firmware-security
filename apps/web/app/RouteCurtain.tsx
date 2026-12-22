'use client';
import { startTransition, useEffect, useRef, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';

// Lusion-style route curtain: internal navigation is intercepted, a two-tone
// skewed wipe covers the viewport, the route swaps underneath, then the wipe
// continues out the other side — hard cuts become a fluid transit.
//
// Decoupling: anything can request a choreographed trip by dispatching the
// `sf:transit` CustomEvent with { href } (the command palette does); plain
// internal <a> clicks are intercepted at document level (capture) with the
// usual escape hatches respected (modifier keys, new tabs, external links).
// Reduced motion: the curtain never mounts and clicks pass through untouched.

const SETTLE_MS = 16;
const REVEAL_MS = 220;
const SAFETY_MS = 900; // guarantees the curtain never blocks/stalls a transition

const ROUTE_ORDER = ['/', '/dashboard', '/intake', '/telemetry', '/devices', '/lab', '/emulator', '/attacks', '/audit', '/radar', '/reports', '/ml', '/defense', '/copilot', '/account'];

function normalizePath(href: string): string {
  const base = href.split(/[?#]/)[0] || '/';
  return base.length > 1 && base.endsWith('/') ? base.slice(0, -1) : base;
}

export default function RouteCurtain() {
  const router = useRouter();
  const pathname = usePathname();
  const [phase, setPhase] = useState<'idle' | 'cover' | 'reveal'>('idle');
  const [dir, setDir] = useState<'fwd' | 'back'>('fwd');
  const [dest, setDest] = useState('TRANSIT');
  const pendingRef = useRef<string | null>(null);
  const timersRef = useRef<number[]>([]);
  const reducedRef = useRef(false);
  const pathnameRef = useRef(pathname);
  pathnameRef.current = pathname;

  useEffect(() => {
    reducedRef.current = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }, []);

  const clearTimers = () => {
    timersRef.current.forEach((t) => clearTimeout(t));
    timersRef.current = [];
  };
  const later = (fn: () => void, ms: number) => {
    timersRef.current.push(window.setTimeout(fn, ms));
  };

  const startTransitRef = useRef<(href: string) => void>(() => {});
  const prefetchedRef = useRef<Set<string>>(new Set());
  startTransitRef.current = (href: string) => {
    const curPath = pathnameRef.current;
    const targetPath = normalizePath(href);
    const curFull = typeof window !== 'undefined' ? `${window.location.pathname}${window.location.search}` : curPath;
    if (reducedRef.current || href === curFull || targetPath === curPath) {
      startTransition(() => router.push(href));
      return;
    }
    clearTimers();
    const from = ROUTE_ORDER.indexOf(curPath);
    const to = ROUTE_ORDER.indexOf(targetPath);
    setDir(from === -1 || to === -1 || to >= from ? 'fwd' : 'back');
    setDest((targetPath.replace(/^\//, '').replace(/-/g, ' ').toUpperCase()) || 'FORGE');
    pendingRef.current = targetPath;
    setPhase('cover');
    // Push navigation immediately (zero click delay) inside startTransition while the curtain animates cleanly.
    startTransition(() => router.push(href));
    later(() => setPhase((p) => (p === 'cover' ? 'reveal' : p)), SAFETY_MS);
    later(() => {
      pendingRef.current = null;
      setPhase('idle');
    }, SAFETY_MS + REVEAL_MS);
  };

  useEffect(() => {
    const prefetchTarget = (el: EventTarget | null) => {
      const a = (el as Element | null)?.closest?.('a') as HTMLAnchorElement | null;
      if (!a) return;
      const href = a.getAttribute('href');
      if (!href || !href.startsWith('/') || href.startsWith('//') || a.target === '_blank' || a.hasAttribute('download')) return;
      const norm = normalizePath(href);
      if (norm === pathnameRef.current || prefetchedRef.current.has(norm)) return;
      if (prefetchedRef.current.size >= 32) prefetchedRef.current.clear();
      prefetchedRef.current.add(norm);
      try {
        router.prefetch(href);
      } catch {
        /* ignore offline prefetch errors */
      }
    };
    const onPointerEnter = (e: PointerEvent) => prefetchTarget(e.target);
    const onFocusIn = (e: FocusEvent) => prefetchTarget(e.target);
    const onClick = (e: MouseEvent) => {
      if (e.defaultPrevented || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey) return;
      const a = (e.target as Element | null)?.closest?.('a') as HTMLAnchorElement | null;
      if (!a) return;
      const href = a.getAttribute('href');
      if (!href || !href.startsWith('/') || href.startsWith('//') || a.target === '_blank' || a.hasAttribute('download')) return;
      const curFull = `${window.location.pathname}${window.location.search}`;
      if (href === curFull) return;
      e.preventDefault();
      startTransitRef.current(href);
    };
    const onTransit = (e: Event) => {
      const href = (e as CustomEvent<{ href?: string }>).detail?.href;
      if (typeof href === 'string' && href.startsWith('/')) startTransitRef.current(href);
    };
    document.addEventListener('pointerenter', onPointerEnter, { capture: true, passive: true });
    document.addEventListener('focusin', onFocusIn, { capture: true, passive: true });
    document.addEventListener('click', onClick, true);
    window.addEventListener('sf:transit', onTransit);
    return () => {
      document.removeEventListener('pointerenter', onPointerEnter, true);
      document.removeEventListener('focusin', onFocusIn, true);
      document.removeEventListener('click', onClick, true);
      window.removeEventListener('sf:transit', onTransit);
    };
  }, [router]);

  useEffect(() => {
    if (phase === 'idle') return;
    if (pendingRef.current && pathname === pendingRef.current) {
      clearTimers();
      pendingRef.current = null;
      later(() => setPhase('reveal'), SETTLE_MS);
      later(() => setPhase('idle'), SETTLE_MS + REVEAL_MS);
    }
  }, [pathname, phase]);

  useEffect(() => clearTimers, []);

  if (phase === 'idle') return null;
  return (
    <div
      className={`sf-curtain${dir === 'back' ? ' sf-curtain--back' : ''}${phase === 'reveal' ? ' out' : ''}`}
      style={{ pointerEvents: 'none' }}
      aria-hidden
    >
      <div className="sf-curtain-panel a" />
      <div className="sf-curtain-panel b" />
      <div className="sf-curtain-iris" />
      <div className="sf-curtain-ring-outer" />
      <div className="sf-curtain-flare" />
      <div className="sf-curtain-center">
        <span className="sf-curtain-glyph">◈</span>
        <span className="sf-curtain-word">4K UHD · SF://{dest}</span>
        <span className="sf-curtain-line" />
      </div>
    </div>
  );
}
