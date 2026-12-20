'use client';
import { useEffect, useRef } from 'react';
import { useQuality } from '../quality';
import { canvasBakeCache } from '../lib/cacheMemory';
import { recordEngineFrameSample, getRenderEngineSnapshot } from '../lib/renderEngine';

export type CanvasTheme =
  | 'login-vault'
  | 'signup-genesis'
  | 'dashboard-telemetry'
  | 'devices-usb'
  | 'radar-sweep'
  | 'reports-ledger'
  | 'attacks-matrix'
  | 'account-shield'
  | 'copilot-neural'
  | 'emulator-twin'
  | 'lab-bench'
  | 'finding-evidence'
  | 'audit-network'
  | 'intake-binary'
  | 'telemetry-siem';

const PALETTES: Record<CanvasTheme, { c1: string; c2: string; c3: string; mode: 'orbital' | 'sweep' | 'grid' | 'pulse' }> = {
  'login-vault': { c1: '#22d3ee', c2: '#38bdf8', c3: '#0f172a', mode: 'orbital' },
  'signup-genesis': { c1: '#a855f7', c2: '#22d3ee', c3: '#090d1f', mode: 'pulse' },
  'dashboard-telemetry': { c1: '#22d3ee', c2: '#a855f7', c3: '#020617', mode: 'grid' },
  'devices-usb': { c1: '#34d399', c2: '#22d3ee', c3: '#020617', mode: 'pulse' },
  'radar-sweep': { c1: '#f43f5e', c2: '#a855f7', c3: '#020617', mode: 'sweep' },
  'reports-ledger': { c1: '#38bdf8', c2: '#34d399', c3: '#020617', mode: 'grid' },
  'attacks-matrix': { c1: '#fb7185', c2: '#f59e0b', c3: '#09050e', mode: 'sweep' },
  'account-shield': { c1: '#34d399', c2: '#a855f7', c3: '#020617', mode: 'orbital' },
  'copilot-neural': { c1: '#a855f7', c2: '#38bdf8', c3: '#04091a', mode: 'pulse' },
  'emulator-twin': { c1: '#22d3ee', c2: '#34d399', c3: '#020617', mode: 'grid' },
  'lab-bench': { c1: '#f59e0b', c2: '#22d3ee', c3: '#020617', mode: 'orbital' },
  'finding-evidence': { c1: '#f43f5e', c2: '#22d3ee', c3: '#020617', mode: 'sweep' },
  'audit-network': { c1: '#34d399', c2: '#38bdf8', c3: '#020617', mode: 'sweep' },
  'intake-binary': { c1: '#38bdf8', c2: '#22d3ee', c3: '#020617', mode: 'grid' },
  'telemetry-siem': { c1: '#f43f5e', c2: '#22d3ee', c3: '#040816', mode: 'pulse' },
};

function mulberry(seed: number) {
  let a = seed >>> 0;
  return () => {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function getCachedGlowStamp(cA: string, cB?: string): HTMLCanvasElement {
  const key = `glow-stamp:${cA}:${cB ?? ''}`;
  const cached = canvasBakeCache.get(key) as HTMLCanvasElement | undefined;
  if (cached) return cached;
  const stamp = document.createElement('canvas');
  stamp.width = 256;
  stamp.height = 256;
  const sg = stamp.getContext('2d');
  if (sg) {
    const grad = sg.createRadialGradient(128, 128, 0, 128, 128, 128);
    grad.addColorStop(0, `${cA}2b`);
    if (cB) grad.addColorStop(0.5, `${cB}14`);
    grad.addColorStop(1, 'rgba(2,6,23,0)');
    sg.fillStyle = grad;
    sg.fillRect(0, 0, 256, 256);
  }
  canvasBakeCache.set(key, stamp, 256 * 256 * 4);
  return stamp;
}

// High-performance 2D Canvas atmospheric backdrop with cached glow stamps,
// quality-adaptive 120fps delta-time (dt) physics, IntersectionObserver, and visibilitychange pausing.
export default function PageCanvas({
  theme,
  opacity = 0.58,
  mode = 'animated',
}: {
  theme: CanvasTheme;
  opacity?: number;
  /** "static" paints one frame (plus resize repaints) with zero rAF/pointer listeners. */
  mode?: 'animated' | 'static';
}) {
  const ref = useRef<HTMLCanvasElement>(null);
  const quality = useQuality();

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const cfg = PALETTES[theme];
    const rng = mulberry(theme.split('').reduce((a, ch) => a * 31 + ch.charCodeAt(0), 7));
    const nodeCount = quality.tier === 'low' ? 16 : quality.tier === 'standard' ? 24 : 30;
    const nodes = Array.from({ length: nodeCount }, () => {
      const z = 0.35 + rng() * 0.9; // 3D focal depth plane [0.35 .. 1.25]
      return {
        x: rng(),
        y: rng(),
        z,
        vx: (rng() - 0.5) * 0.0002 * z,
        vy: (rng() - 0.5) * 0.0002 * z,
        r: (1.1 + rng() * 1.9) * (0.6 + z * 0.55),
        alt: rng() > 0.5,
      };
    });

    // Adaptive cadence: uncapped (up to 120fps+) on ultra/high, ~60fps on standard, ~30fps on low
    const minFrameIntervalMs =
      quality.tier === 'ultra' || quality.tier === 'high'
        ? 8.0
        : quality.tier === 'standard'
          ? 16.2
          : 33.0;

    let px = 0.5;
    let py = 0.5;
    let tx = 0.5;
    let ty = 0.5;

    const onPointer = (e: PointerEvent) => {
      if (!window.innerWidth || !window.innerHeight) return;
      tx = e.clientX / window.innerWidth;
      ty = e.clientY / window.innerHeight;
    };

    const resize = () => {
      const dpr = Math.min(1.5, quality.bakeDpr || 1.5, window.devicePixelRatio || 1);
      const w = Math.max(1, canvas.clientWidth);
      const h = Math.max(1, canvas.clientHeight);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    resize();

    const stamp1 = getCachedGlowStamp(cfg.c1, cfg.c2);
    const stamp2 = getCachedGlowStamp(cfg.c2);

    const draw = (ms: number, dtFactor: number) => {
      const t = ms * 0.001;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (!w || !h) return;

      const lerpAlpha = 1 - Math.pow(1 - 0.06, dtFactor);
      px += (tx - px) * lerpAlpha;
      py += (ty - py) * lerpAlpha;

      ctx.clearRect(0, 0, w, h);

      // Adaptive multi-engine degrade: shed the most expensive layers first when
      // the render coordinator reports sustained frame-budget pressure.
      const engineLevel = getRenderEngineSnapshot().degradeLevel;

      const r1 = Math.max(w, h) * 0.72;
      ctx.drawImage(stamp1, w * (0.28 + (px - 0.5) * 0.14) - r1, h * (0.28 + (py - 0.5) * 0.14) - r1, r1 * 2, r1 * 2);

      const r2 = Math.max(w, h) * 0.52;
      ctx.drawImage(stamp2, w * (0.76 - (px - 0.5) * 0.1) - r2, h * (0.74 - (py - 0.5) * 0.1) - r2, r2 * 2, r2 * 2);

      for (const n of nodes) {
        if (!reduced) {
          n.x = (n.x + n.vx * dtFactor + 1) % 1;
          n.y = (n.y + n.vy * dtFactor + 1) % 1;
        }
      }
      const tiltX = (px - 0.5) * 0.065;
      const tiltY = (py - 0.5) * 0.065;
      const maxDistSq = 205 * 205;
      ctx.lineWidth = 0.8;
      ctx.strokeStyle = cfg.c1;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const ax = (a.x + tiltX * a.z) * w;
        const ay = (a.y + tiltY * a.z) * h;
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const bx = (b.x + tiltX * b.z) * w;
          const by = (b.y + tiltY * b.z) * h;
          const dx = ax - bx;
          const dy = ay - by;
          const dSq = dx * dx + dy * dy;
          if (dSq < maxDistSq) {
            ctx.globalAlpha = (1 - Math.sqrt(dSq) / 205) * 0.16 * Math.min(1, (a.z + b.z) * 0.5);
            ctx.beginPath();
            ctx.moveTo(ax, ay);
            ctx.lineTo(bx, by);
            ctx.stroke();
            if (!reduced && engineLevel < 3 && (i + j) % 7 === 0) {
              const p = (t * 0.38 + (i * 0.17 + j * 0.23)) % 1;
              ctx.globalAlpha = 0.72;
              ctx.fillStyle = cfg.c2;
              ctx.beginPath();
              ctx.arc(ax + (bx - ax) * p, ay + (by - ay) * p, 1.65, 0, Math.PI * 2);
              ctx.fill();
            }
          }
        }
        ctx.globalAlpha = Math.min(0.85, 0.35 + a.z * 0.32);
        ctx.fillStyle = a.alt ? cfg.c2 : cfg.c1;
        ctx.beginPath();
        ctx.arc(ax, ay, a.r, 0, Math.PI * 2);
        ctx.fill();
      }
      ctx.globalAlpha = 1;

      const cx = w * 0.5 + (px - 0.5) * 52;
      const cy = h * 0.45 + (py - 0.5) * 38;
      const baseR = Math.min(w, h) * 0.35;

      // Dual 3D tilted gimbal rings behind every mode for volumetric scene depth
      for (let g = 0; g < 2; g++) {
        const gr = baseR * (0.95 + g * 0.28);
        ctx.strokeStyle = g === 0 ? `${cfg.c1}22` : `${cfg.c2}1c`;
        ctx.lineWidth = 1.1;
        ctx.setLineDash(g === 1 ? [8, 12] : []);
        ctx.beginPath();
        ctx.ellipse(
          cx,
          cy,
          gr,
          gr * (0.38 + Math.abs(py - 0.5) * 0.22),
          (reduced ? 0.18 : t * (g === 0 ? 0.09 : -0.06)) + (px - 0.5) * 0.35,
          0,
          Math.PI * 2,
        );
        ctx.stroke();
      }
      ctx.setLineDash([]);

      if (cfg.mode === 'orbital' || cfg.mode === 'pulse') {
        for (let i = 0; i < 4; i++) {
          const r = baseR * (0.42 + i * 0.24) + (reduced ? 0 : Math.sin(t * 0.7 + i) * 10);
          ctx.strokeStyle = i % 2 === 0 ? `${cfg.c1}3c` : `${cfg.c2}2e`;
          ctx.lineWidth = i === 0 ? 1.5 : 1;
          ctx.setLineDash(i % 2 === 1 ? [6, 10] : []);
          ctx.beginPath();
          ctx.ellipse(cx, cy, r, r * (cfg.mode === 'orbital' ? 0.52 : 0.92), reduced ? 0.2 : t * 0.08 * (i % 2 ? 1 : -1), 0, Math.PI * 2);
          ctx.stroke();
        }
        ctx.setLineDash([]);
      }

      if (cfg.mode === 'sweep') {
        const rings = 4;
        for (let i = 1; i <= rings; i++) {
          ctx.strokeStyle = `${cfg.c1}26`;
          ctx.lineWidth = 1;
          ctx.beginPath();
          ctx.arc(cx, cy, (baseR * 1.4 * i) / rings, 0, Math.PI * 2);
          ctx.stroke();
        }
        const angle = reduced ? 0.8 : t * 0.55;
        ctx.strokeStyle = `${cfg.c1}66`;
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(angle) * baseR * 1.4, cy + Math.sin(angle) * baseR * 1.4);
        ctx.stroke();
      }

      if (cfg.mode === 'grid') {
        const cols = 14;
        const rows = 9;
        ctx.strokeStyle = `${cfg.c1}1c`;
        ctx.lineWidth = 1;
        for (let c = 0; c <= cols; c++) {
          const x = (w / cols) * c;
          ctx.beginPath();
          ctx.moveTo(x, h * 0.52);
          ctx.lineTo(w * 0.5 + (x - w * 0.5) * 2.1, h);
          ctx.stroke();
        }
        const drift = reduced ? 0 : (t * 0.22) % 1;
        for (let r = 0; r < rows; r++) {
          const f = ((r + drift) / rows) ** 1.6;
          const y = h * 0.52 + f * (h * 0.48);
          ctx.beginPath();
          ctx.moveTo(0, y);
          ctx.lineTo(w, y);
          ctx.stroke();
        }
      }

      // Isometric 3D Wireframe Polyhedron (perspective Euler projection synced to mouse tilt & 120Hz tick)
      if (!reduced && engineLevel < 2 && (quality.tier === 'ultra' || quality.tier === 'high' || quality.tier === 'standard')) {
        const ax = (t * 0.34) + (py - 0.5) * 1.1;
        const ay = (t * 0.46) + (px - 0.5) * 1.3;
        const cosX = Math.cos(ax), sinX = Math.sin(ax);
        const cosY = Math.cos(ay), sinY = Math.sin(ay);
        const cubeR = Math.min(w, h) * 0.13;
        const ox = w * 0.78 + (px - 0.5) * 34;
        const oy = h * 0.3 + (py - 0.5) * 26;
        const proj = (vx: number, vy: number, vz: number) => {
          const x1 = vx * cosY - vz * sinY;
          const z1 = vx * sinY + vz * cosY;
          const y2 = vy * cosX - z1 * sinX;
          const z2 = vy * sinX + z1 * cosX;
          const scale = 3.2 / (3.2 - z2);
          return [ox + x1 * cubeR * scale, oy + y2 * cubeR * scale] as const;
        };
        const verts = [
          [-1, -1, -1], [1, -1, -1], [1, 1, -1], [-1, 1, -1],
          [-1, -1, 1], [1, -1, 1], [1, 1, 1], [-1, 1, 1],
        ].map(([vx, vy, vz]) => proj(vx, vy, vz));
        const edges = [
          [0, 1], [1, 2], [2, 3], [3, 0],
          [4, 5], [5, 6], [6, 7], [7, 4],
          [0, 4], [1, 5], [2, 6], [3, 7],
        ];
        ctx.strokeStyle = `${cfg.c2}3a`;
        ctx.lineWidth = 1.05;
        ctx.beginPath();
        for (const [e0, e1] of edges) {
          ctx.moveTo(verts[e0][0], verts[e0][1]);
          ctx.lineTo(verts[e1][0], verts[e1][1]);
        }
        ctx.stroke();

        // Gyroscopic dual orbital frame flanking the isometric polyhedron
        ctx.strokeStyle = `${cfg.c1}2b`;
        ctx.lineWidth = 0.85;
        ctx.beginPath();
        ctx.ellipse(ox, oy, cubeR * 1.85, cubeR * 0.62, t * 0.18 + (px - 0.5) * 0.4, 0, Math.PI * 2);
        ctx.stroke();
        ctx.beginPath();
        ctx.ellipse(ox, oy, cubeR * 1.55, cubeR * 0.48, -t * 0.24 - (py - 0.5) * 0.4, 0, Math.PI * 2);
        ctx.stroke();
      }
    };

    if (reduced || mode === 'static') {
      ro.disconnect();
      const paintOnce = () => {
        resize();
        draw(0, 1);
      };
      paintOnce();
      const staticRo = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(paintOnce) : null;
      staticRo?.observe(canvas);
      return () => staticRo?.disconnect();
    }

    let raf = 0;
    let alive = true;
    let inView = true;
    let lastDraw = 0;
    let slowDrawBudget = false;

    const tick = (ms: number) => {
      raf = 0;
      if (!alive || !inView || document.visibilityState !== 'visible') {
        lastDraw = 0;
        return;
      }
      if (lastDraw === 0) {
        lastDraw = ms;
        const d0 = performance.now();
        draw(ms, 1);
        slowDrawBudget = performance.now() - d0 > 12;
      } else {
        const elapsed = ms - lastDraw;
        // Allow 0.5ms tolerance on high/ultra unless draw itself takes >12ms (software raster), then yield at ~30Hz
        const threshold = slowDrawBudget
          ? 32.0
          : quality.tier === 'ultra' || quality.tier === 'high'
            ? 7.5
            : minFrameIntervalMs;
        if (elapsed >= threshold) {
          const dtSec = Math.min(0.05, Math.max(0.001, elapsed / 1000));
          const dtFactor = dtSec * 60;
          lastDraw = ms;
          const d0 = performance.now();
          draw(ms, dtFactor);
          const drawCostMs = performance.now() - d0;
          recordEngineFrameSample(drawCostMs);
          slowDrawBudget = drawCostMs > 12;
        }
      }
      raf = requestAnimationFrame(tick);
    };

    const startLoop = () => {
      if (alive && inView && document.visibilityState === 'visible') {
        if (!raf) {
          lastDraw = 0;
          raf = requestAnimationFrame(tick);
        }
      } else {
        lastDraw = 0;
        if (raf) {
          cancelAnimationFrame(raf);
          raf = 0;
        }
      }
    };

    const io =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((e) => e.isIntersecting);
              startLoop();
            },
            { rootMargin: '100px' },
          )
        : null;
    io?.observe(canvas);
    document.addEventListener('visibilitychange', startLoop);
    startLoop();
    window.addEventListener('pointermove', onPointer, { passive: true });
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io?.disconnect();
      document.removeEventListener('visibilitychange', startLoop);
      ro.disconnect();
      window.removeEventListener('pointermove', onPointer);
    };
  }, [theme, quality.tier, quality.bakeDpr, mode]);

  return (
    <canvas
      ref={ref}
      aria-hidden
      data-canvas-theme={theme}
      data-quality-tier={quality.tier}
      style={{
        position: 'fixed',
        inset: 0,
        width: '100%',
        height: '100%',
        zIndex: 0,
        opacity,
        pointerEvents: 'none',
      }}
    />
  );
}
