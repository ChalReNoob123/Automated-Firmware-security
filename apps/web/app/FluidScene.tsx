'use client';
import { useEffect, useRef } from 'react';
import { detectQuality } from './quality';
import { canvasBakeCache } from './lib/cacheMemory';

const BLOBS = [
  { x: 0.22, y: 0.3, r: 0.42, hue: 190, sat: 88, light: 60, dx: 0.00013, dy: 0.00009, ph: 0.0, a: 0.55 },
  { x: 0.78, y: 0.22, r: 0.36, hue: 275, sat: 84, light: 60, dx: -0.00011, dy: 0.00012, ph: 1.7, a: 0.5 },
  { x: 0.6, y: 0.72, r: 0.5, hue: 210, sat: 88, light: 58, dx: 0.00009, dy: -0.00008, ph: 3.1, a: 0.44 },
  { x: 0.15, y: 0.78, r: 0.34, hue: 262, sat: 84, light: 58, dx: -0.00013, dy: -0.00006, ph: 4.4, a: 0.45 },
  { x: 0.88, y: 0.62, r: 0.3, hue: 185, sat: 90, light: 58, dx: 0.0001, dy: 0.00011, ph: 5.2, a: 0.42 },
  { x: 0.45, y: 0.12, r: 0.26, hue: 250, sat: 86, light: 62, dx: -0.00008, dy: 0.0001, ph: 2.6, a: 0.38 },
] as const;

function bakeAuraSprite(hue: number, sat: number, light: number, alpha: number): HTMLCanvasElement {
  const size = 256;
  const c = document.createElement('canvas');
  c.width = size;
  c.height = size;
  const sg = c.getContext('2d');
  if (sg) {
    const g = sg.createRadialGradient(128, 128, 0, 128, 128, 128);
    g.addColorStop(0, `hsla(${hue}, ${sat}%, ${Math.min(92, light + 22)}%, ${alpha.toFixed(3)})`);
    g.addColorStop(0.28, `hsla(${hue}, ${sat}%, ${light}%, ${(alpha * 0.72).toFixed(3)})`);
    g.addColorStop(0.62, `hsla(${(hue + 14) % 360}, ${sat}%, ${Math.max(30, light - 12)}%, ${(alpha * 0.28).toFixed(3)})`);
    g.addColorStop(1, 'hsla(230, 80%, 25%, 0)');
    sg.fillStyle = g;
    sg.fillRect(0, 0, size, size);
  }
  return c;
}

// Pre-bake HDR-inspired multi-stop chromatic aura sprites into shared LRU
// canvas cache so 60Hz animation & navigations do zero redundant gradient bakes.
function getAuraSprite(idx: number, hue: number, sat: number, light: number, alpha: number): HTMLCanvasElement {
  const key = `fluid-aura:${idx}:${hue}:${alpha.toFixed(2)}`;
  const cached = canvasBakeCache.get(key) as HTMLCanvasElement | undefined;
  if (cached) return cached;
  const c = bakeAuraSprite(hue, sat, light, alpha);
  canvasBakeCache.set(key, c, c.width * c.height * 4);
  return c;
}

// Fluid aurora: additive HDR multi-stop aura sprites drifting on a 2D canvas.
// Zero per-frame heap allocations, shared LRU sprite cache, quality-scaled DPR,
// IntersectionObserver & visibilitychange gated so off-screen/hidden fluids cost 0% CPU/GPU.
export default function FluidScene({ opacity = 0.5 }: { opacity?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const q = detectQuality();
    const sprites = BLOBS.map((b, i) => getAuraSprite(i, b.hue, b.sat, b.light, b.a));

    let px = 0.5;
    let py = 0.5;
    let tx = 0.5;
    let ty = 0.5;
    const onPointer = (e: PointerEvent) => {
      const r = canvas.getBoundingClientRect();
      if (!r.width || !r.height) return;
      tx = (e.clientX - r.left) / r.width;
      ty = (e.clientY - r.top) / r.height;
    };

    let dprEff = 1;
    const resize = () => {
      const ceiling = q.tier === 'ultra' ? 1.15 : 0.9;
      dprEff = Math.min(ceiling, (window.devicePixelRatio || 1) * 0.65);
      const w = Math.max(1, canvas.clientWidth);
      const h = Math.max(1, canvas.clientHeight);
      canvas.width = Math.round(w * dprEff);
      canvas.height = Math.round(h * dprEff);
      ctx.setTransform(dprEff, 0, 0, dprEff, 0, 0);
    };
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    resize();

    const paint = (t: number) => {
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (!w || !h) return;
      ctx.clearRect(0, 0, w, h);
      ctx.globalCompositeOperation = 'lighter';
      px += (tx - px) * 0.025;
      py += (ty - py) * 0.025;
      const minDim = Math.min(w, h);
      for (let i = 0; i < BLOBS.length; i++) {
        const b = BLOBS[i];
        const wob = reduced ? 0 : Math.sin(t * b.dx + b.ph) * 0.085;
        const wob2 = reduced ? 0 : Math.cos(t * b.dy + b.ph) * 0.065;
        const cx = (b.x + wob + (px - 0.5) * 0.055) * w;
        const cy = (b.y + wob2 + (py - 0.5) * 0.055) * h;
        const rad = b.r * minDim * (reduced ? 1 : 0.9 + Math.sin(t * b.dy + b.ph) * 0.06);
        ctx.globalAlpha = reduced ? 0.62 : 0.72 + 0.24 * Math.sin(t * b.dx + b.ph);
        ctx.drawImage(sprites[i], cx - rad, cy - rad, rad * 2, rad * 2);
      }
      ctx.globalAlpha = 1;
      ctx.globalCompositeOperation = 'source-over';
    };

    if (reduced) {
      paint(0);
      return () => ro.disconnect();
    }

    let raf = 0;
    let live = true;
    let inView = true;
    const loop = (t: number) => {
      raf = 0;
      if (!live || !inView || document.visibilityState !== 'visible') return;
      paint(t);
      raf = requestAnimationFrame(loop);
    };
    const startLoop = () => {
      if (live && inView && document.visibilityState === 'visible' && !raf) {
        raf = requestAnimationFrame(loop);
      }
    };
    const io =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((e) => e.isIntersecting);
              if (inView) startLoop();
              else {
                cancelAnimationFrame(raf);
                raf = 0;
              }
            },
            { rootMargin: '120px' },
          )
        : null;
    io?.observe(canvas);
    document.addEventListener('visibilitychange', startLoop);
    startLoop();
    window.addEventListener('pointermove', onPointer, { passive: true });

    return () => {
      live = false;
      cancelAnimationFrame(raf);
      io?.disconnect();
      document.removeEventListener('visibilitychange', startLoop);
      ro.disconnect();
      window.removeEventListener('pointermove', onPointer);
    };
  }, []);

  return (
    <canvas
      ref={ref}
      aria-hidden
      style={{
        position: 'absolute',
        inset: 0,
        width: '100%',
        height: '100%',
        opacity,
        mixBlendMode: 'screen',
        pointerEvents: 'none',
      }}
    />
  );
}
