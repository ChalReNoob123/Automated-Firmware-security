'use client';
import { memo, useEffect, useRef } from 'react';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { useHydrated } from '../lib/useHydrated';
import { useHydrationSnapshot } from '../lib/hydrationEngine';

// Global zero-allocation 3D perspective scrolling particle & glass filament field.
// Responds smoothly to scroll velocity (window.scrollY) and pointer parallax so
// transparent 3D glass panels reveal depth layers drifting behind every page.

const MAX_PARTICLE_COUNT = 84;
const FIELD_Z = 1000;
const LINK_DIST_SQ = 138 * 138;

function ScrollParticleFieldInner() {
  const reduced = useSafeReducedMotion();
  const hydrated = useHydrated();
  const hydrationSnap = useHydrationSnapshot();
  const activeCountRef = useRef(MAX_PARTICLE_COUNT);
  activeCountRef.current = Math.max(16, Math.min(MAX_PARTICLE_COUNT, hydrationSnap.budgets.particleCount));
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    if (!hydrated || reduced) return;
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    let width = Math.max(1, window.innerWidth);
    let height = Math.max(1, window.innerHeight);
    let dpr = Math.min(1.6, window.devicePixelRatio || 1);

    const resize = () => {
      width = Math.max(1, window.innerWidth);
      height = Math.max(1, window.innerHeight);
      dpr = Math.min(1.6, window.devicePixelRatio || 1);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();

    // Preallocated flat typed buffers (zero GC churn per frame)
    const px = new Float32Array(MAX_PARTICLE_COUNT);
    const py = new Float32Array(MAX_PARTICLE_COUNT);
    const pz = new Float32Array(MAX_PARTICLE_COUNT);
    const pr = new Float32Array(MAX_PARTICLE_COUNT);
    const pHue = new Uint8Array(MAX_PARTICLE_COUNT); // 0=cyan, 1=violet, 2=sapphire
    const sx = new Float32Array(MAX_PARTICLE_COUNT);
    const sy = new Float32Array(MAX_PARTICLE_COUNT);
    const sa = new Float32Array(MAX_PARTICLE_COUNT);

    // Deterministic seeded PRNG for consistent initial distribution
    let seed = 0x51f0a3;
    const rnd = () => {
      seed = (seed * 1664525 + 1013904223) >>> 0;
      return seed / 4294967296;
    };

    for (let i = 0; i < MAX_PARTICLE_COUNT; i++) {
      px[i] = (rnd() - 0.5) * width * 1.45;
      py[i] = (rnd() - 0.5) * height * 1.6;
      pz[i] = rnd() * FIELD_Z;
      pr[i] = 0.8 + rnd() * 2.1;
      pHue[i] = i % 3;
    }

    let scrollY = window.scrollY;
    let targetScrollY = scrollY;
    let scrollVel = 0;
    let pointerX = 0;
    let pointerY = 0;
    let smoothPtrX = 0;
    let smoothPtrY = 0;
    let raf = 0;
    let lastTs = performance.now();
    let alive = true;

    const onScroll = () => {
      targetScrollY = window.scrollY;
    };
    const onPointer = (e: PointerEvent) => {
      pointerX = (e.clientX / Math.max(1, width) - 0.5) * 2;
      pointerY = (e.clientY / Math.max(1, height) - 0.5) * 2;
    };

    const draw = (now: number) => {
      raf = 0;
      if (!alive || document.visibilityState !== 'visible') return;
      const dt = Math.min(0.05, Math.max(0.008, (now - lastTs) / 1000));
      lastTs = now;

      const deltaScroll = targetScrollY - scrollY;
      scrollY += deltaScroll * Math.min(1, dt * 8);
      scrollVel = Math.max(-420, Math.min(420, deltaScroll * 18));
      smoothPtrX += (pointerX - smoothPtrX) * Math.min(1, dt * 4);
      smoothPtrY += (pointerY - smoothPtrY) * Math.min(1, dt * 4);

      ctx.clearRect(0, 0, width, height);
      const cx = width * 0.5;
      const cy = height * 0.5;
      const focal = 520;
      const halfW = width * 0.72;
      const halfH = height * 0.82;

      const zStep = (26 + Math.abs(scrollVel) * 0.9) * dt;
      const yScrollShift = scrollVel * 0.65 * dt;
      const activeCount = activeCountRef.current;

      for (let i = 0; i < activeCount; i++) {
        pz[i] -= zStep;
        py[i] -= yScrollShift * (0.45 + (FIELD_Z - pz[i]) / FIELD_Z);

        if (pz[i] <= 24) {
          pz[i] = FIELD_Z;
          px[i] = (rnd() - 0.5) * width * 1.45;
          py[i] = (rnd() - 0.5) * height * 1.6;
        }
        if (py[i] < -halfH) py[i] += halfH * 2;
        if (py[i] > halfH) py[i] -= halfH * 2;

        const scale = focal / (focal + pz[i]);
        const x = cx + (px[i] - smoothPtrX * 52) * scale;
        const y = cy + (py[i] - smoothPtrY * 36) * scale;
        const alpha = Math.max(0.06, Math.min(0.82, (1 - pz[i] / FIELD_Z) * 0.86));
        sx[i] = x;
        sy[i] = y;
        sa[i] = alpha;

        if (x < -40 || x > width + 40 || y < -40 || y > height + 40) continue;

        const rad = Math.max(0.7, pr[i] * scale * 1.35);
        const h = pHue[i];
        ctx.fillStyle =
          h === 0
            ? `rgba(34,211,238,${alpha.toFixed(3)})`
            : h === 1
              ? `rgba(168,85,247,${(alpha * 0.9).toFixed(3)})`
              : `rgba(125,211,252,${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(x, y, rad, 0, Math.PI * 2);
        ctx.fill();

        if (rad > 1.75) {
          ctx.fillStyle = h === 1 ? `rgba(168,85,247,${(alpha * 0.14).toFixed(3)})` : `rgba(34,211,238,${(alpha * 0.14).toFixed(3)})`;
          ctx.beginPath();
          ctx.arc(x, y, rad * 3.1, 0, Math.PI * 2);
          ctx.fill();
        }
      }

      // Connect nearby foreground particles with whisper-thin glass filaments
      ctx.lineWidth = 0.7;
      for (let i = 0; i < activeCount; i++) {
        if (sa[i] < 0.24 || pz[i] > 680) continue;
        const x1 = sx[i];
        const y1 = sy[i];
        if (x1 < -halfW || x1 > width + halfW) continue;
        for (let j = i + 1; j < activeCount; j++) {
          if (sa[j] < 0.24 || pz[j] > 680) continue;
          const dx = x1 - sx[j];
          const dy = y1 - sy[j];
          const d2 = dx * dx + dy * dy;
          if (d2 < LINK_DIST_SQ) {
            const lineAlpha = (1 - d2 / LINK_DIST_SQ) * Math.min(sa[i], sa[j]) * 0.26;
            ctx.strokeStyle = `rgba(103,232,249,${lineAlpha.toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(x1, y1);
            ctx.lineTo(sx[j], sy[j]);
            ctx.stroke();
          }
        }
      }

      raf = requestAnimationFrame(draw);
    };

    const onVis = () => {
      if (document.visibilityState === 'visible' && !raf && alive) {
        lastTs = performance.now();
        raf = requestAnimationFrame(draw);
      } else if (document.visibilityState !== 'visible' && raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    };

    window.addEventListener('resize', resize, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('pointermove', onPointer, { passive: true });
    document.addEventListener('visibilitychange', onVis);
    raf = requestAnimationFrame(draw);

    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      window.removeEventListener('resize', resize);
      window.removeEventListener('scroll', onScroll);
      window.removeEventListener('pointermove', onPointer);
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [hydrated, reduced]);

  if (!hydrated || reduced) return null;

  return (
    <canvas
      ref={canvasRef}
      aria-hidden="true"
      className="sf-scroll-particles"
    />
  );
}

export const ScrollParticleField = memo(ScrollParticleFieldInner);
export default ScrollParticleField;
