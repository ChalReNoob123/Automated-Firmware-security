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

// Pre-bake smooth multi-stop chromatic aura sprites into shared LRU canvas cache
// so 60Hz animation & route transitions do zero redundant gradient bakes.
function getAuraSprite(idx: number, hue: number, sat: number, light: number, alpha: number): HTMLCanvasElement {
  const key = `fluid-aura:${idx}:${hue}:${alpha.toFixed(2)}`;
  const cached = canvasBakeCache.get(key) as HTMLCanvasElement | undefined;
  if (cached) return cached;
  const c = bakeAuraSprite(hue, sat, light, alpha);
  canvasBakeCache.set(key, c, c.width * c.height * 4);
  return c;
}

function bakeSilkWaveSprite(hueA: number, hueB: number): HTMLCanvasElement {
  const w = 512;
  const h = 256;
  const c = document.createElement('canvas');
  c.width = w;
  c.height = h;
  const g = c.getContext('2d');
  if (g) {
    const grad = g.createLinearGradient(0, 0, w, h);
    grad.addColorStop(0, `hsla(${hueA}, 92%, 62%, 0)`);
    grad.addColorStop(0.28, `hsla(${hueA}, 92%, 64%, 0.22)`);
    grad.addColorStop(0.5, `hsla(${hueB}, 88%, 66%, 0.34)`);
    grad.addColorStop(0.74, `hsla(${hueA}, 90%, 58%, 0.16)`);
    grad.addColorStop(1, `hsla(${hueB}, 84%, 52%, 0)`);
    g.fillStyle = grad;
    g.beginPath();
    g.moveTo(0, h * 0.65);
    g.bezierCurveTo(w * 0.28, h * 0.12, w * 0.66, h * 0.94, w, h * 0.32);
    g.lineTo(w, h * 0.68);
    g.bezierCurveTo(w * 0.66, h * 1.0, w * 0.28, h * 0.36, 0, h * 0.88);
    g.closePath();
    g.fill();
  }
  return c;
}

function getSilkWaveSprite(slot: number, hueA: number, hueB: number): HTMLCanvasElement {
  const key = `fluid-silk:${slot}:${hueA}:${hueB}`;
  const cached = canvasBakeCache.get(key) as HTMLCanvasElement | undefined;
  if (cached) return cached;
  const c = bakeSilkWaveSprite(hueA, hueB);
  canvasBakeCache.set(key, c, c.width * c.height * 4);
  return c;
}

// Fluid aurora: additive multi-stop aura sprites drifting on a 2D canvas.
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
    const ribbons = [getSilkWaveSprite(0, 192, 268), getSilkWaveSprite(1, 212, 290)];

    let px = 0.5;
    let py = 0.5;
    let tx = 0.5;
    let ty = 0.5;
    let rect = canvas.getBoundingClientRect();
    const updateRect = () => {
      rect = canvas.getBoundingClientRect();
    };
    const onPointer = (e: PointerEvent) => {
      if (!rect.width || !rect.height) return;
      tx = (e.clientX - rect.left) / rect.width;
      ty = (e.clientY - rect.top) / rect.height;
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
      updateRect();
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
      // Silky fluid caustic ribbons drifting through the aurora field
      for (let k = 0; k < ribbons.length; k++) {
        ctx.save();
        const rw = w * (1.28 + k * 0.14);
        const rh = h * (0.64 + k * 0.12);
        const rx = w * 0.5 + (px - 0.5) * 42 + Math.sin(t * 0.00024 + k * 2.1) * (w * 0.08);
        const ry = h * (0.45 + k * 0.16) + (py - 0.5) * 32 + Math.cos(t * 0.00019 + k) * (h * 0.06);
        ctx.translate(rx, ry);
        ctx.rotate(Math.sin(t * 0.00014 + k * 1.6) * 0.22 + (k === 1 ? -0.18 : 0.14));
        ctx.globalAlpha = reduced ? 0.34 : 0.42 + 0.16 * Math.sin(t * 0.0003 + k);
        ctx.drawImage(ribbons[k], -rw * 0.5, -rh * 0.5, rw, rh);
        ctx.restore();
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
    let inView = rect.height > 8 && rect.bottom > -160 && rect.top < window.innerHeight + 160;
    let lastPaint = 0;
    const loop = (t: number) => {
      raf = 0;
      if (!live || !inView || document.visibilityState !== 'visible') return;
      if (t - lastPaint >= 32) {
        lastPaint = t;
        paint(t);
      }
      raf = requestAnimationFrame(loop);
    };
    const startLoop = () => {
      if (live && inView && document.visibilityState === 'visible') {
        if (!raf) raf = requestAnimationFrame(loop);
      } else if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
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
