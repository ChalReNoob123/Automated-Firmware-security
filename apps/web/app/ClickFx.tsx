'use client';
import { useEffect } from 'react';

// Round-18: a universal press pulse — every click lands with a small radial
// ring at the pointer, like the interface acknowledging the hit. The ripple
// elements are created imperatively, appended to <body>, and self-remove
// after the animation: they never touch React-managed DOM, so the round-15a
// hydration rule holds by construction (same pattern as the audio engine's
// delegated listeners). Fine pointers only; skipped under reduced motion.

export default function ClickFx() {
  useEffect(() => {
    const fine = window.matchMedia('(hover: hover) and (pointer: fine)').matches;
    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    if (!fine || reduced) return;
    let active = 0;
    const down = (e: PointerEvent) => {
      if (active >= 4) return;
      active += 1;
      const host = document.createElement('div');
      host.style.cssText = `position:fixed;left:0;top:0;transform:translate3d(${e.clientX}px,${e.clientY}px,0);pointer-events:none;z-index:9998;contain:layout style;`;
      const el = document.createElement('div');
      el.className = 'sf-click-pulse';
      const echo = document.createElement('div');
      echo.className = 'sf-click-echo';
      host.appendChild(el);
      host.appendChild(echo);
      document.body.appendChild(host);

      window.setTimeout(() => {
        active = Math.max(0, active - 1);
        host.remove();
      }, 720);
    };
    document.addEventListener('pointerdown', down, { passive: true });
    return () => document.removeEventListener('pointerdown', down);
  }, []);
  return null; // the pulses live outside React entirely
}
