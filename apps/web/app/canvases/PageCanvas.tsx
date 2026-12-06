'use client';
import { useEffect, useRef } from 'react';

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
  | 'xr-spatial'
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
  'xr-spatial': { c1: '#22d3ee', c2: '#c084fc', c3: '#020617', mode: 'orbital' },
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

// Dedicated 4K/HiDPI background canvas component tailored per route.
// Renders crisp vector fields, connected telemetry nodes, orbital lattices, or
// radar sweeps at native display density (capped at 2x dpr for sustained FPS).
export default function PageCanvas({ theme, opacity = 0.58 }: { theme: CanvasTheme; opacity?: number }) {
  const ref = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    if (!ctx) return;

    const reduced = window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const cfg = PALETTES[theme];
    const rng = mulberry(theme.split('').reduce((a, ch) => a * 31 + ch.charCodeAt(0), 7));
    const nodes = Array.from({ length: 24 }, () => ({
      x: rng(),
      y: rng(),
      vx: (rng() - 0.5) * 0.00018,
      vy: (rng() - 0.5) * 0.00018,
      r: 1.2 + rng() * 1.8,
      alt: rng() > 0.5,
    }));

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
      const dpr = Math.min(1.5, window.devicePixelRatio || 1);
      const w = Math.max(1, canvas.clientWidth);
      const h = Math.max(1, canvas.clientHeight);
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    const ro = new ResizeObserver(resize);
    ro.observe(canvas);
    resize();

    const draw = (ms: number) => {
      const t = ms * 0.001;
      const w = canvas.clientWidth;
      const h = canvas.clientHeight;
      if (!w || !h) return;

      px += (tx - px) * 0.04;
      py += (ty - py) * 0.04;

      ctx.clearRect(0, 0, w, h);

      // Dual radial aurora wash
      const g1 = ctx.createRadialGradient(w * (0.28 + (px - 0.5) * 0.14), h * (0.28 + (py - 0.5) * 0.14), 0, w * 0.35, h * 0.35, Math.max(w, h) * 0.72);
      g1.addColorStop(0, `${cfg.c1}2b`);
      g1.addColorStop(0.5, `${cfg.c2}14`);
      g1.addColorStop(1, 'rgba(2,6,23,0)');
      ctx.fillStyle = g1;
      ctx.fillRect(0, 0, w, h);

      const g2 = ctx.createRadialGradient(w * (0.76 - (px - 0.5) * 0.1), h * (0.74 - (py - 0.5) * 0.1), 0, w * 0.76, h * 0.74, Math.max(w, h) * 0.52);
      g2.addColorStop(0, `${cfg.c2}1c`);
      g2.addColorStop(1, 'rgba(2,6,23,0)');
      ctx.fillStyle = g2;
      ctx.fillRect(0, 0, w, h);

      // Connected telemetry constellation layer
      for (const n of nodes) {
        if (!reduced) {
          n.x = (n.x + n.vx + 1) % 1;
          n.y = (n.y + n.vy + 1) % 1;
        }
      }
      ctx.lineWidth = 0.75;
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        const ax = (a.x + (px - 0.5) * 0.02) * w;
        const ay = (a.y + (py - 0.5) * 0.02) * h;
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const bx = (b.x + (px - 0.5) * 0.02) * w;
          const by = (b.y + (py - 0.5) * 0.02) * h;
          const d = Math.hypot(ax - bx, ay - by);
          if (d < 190) {
            const alpha = Math.round((1 - d / 190) * 34)
              .toString(16)
              .padStart(2, '0');
            ctx.strokeStyle = `${cfg.c1}${alpha}`;
            ctx.beginPath();
            ctx.moveTo(ax, ay);
            ctx.lineTo(bx, by);
            ctx.stroke();
            if (!reduced && (i + j) % 9 === 0) {
              const p = ((t * 0.35 + (i * 0.17 + j * 0.23)) % 1);
              const pxPacket = ax + (bx - ax) * p;
              const pyPacket = ay + (by - ay) * p;
              ctx.fillStyle = `${cfg.c2}aa`;
              ctx.beginPath();
              ctx.arc(pxPacket, pyPacket, 1.55, 0, Math.PI * 2);
              ctx.fill();
            }
          }
        }
        ctx.fillStyle = a.alt ? `${cfg.c2}88` : `${cfg.c1}88`;
        ctx.beginPath();
        ctx.arc(ax, ay, a.r, 0, Math.PI * 2);
        ctx.fill();
      }

      const cx = w * 0.5 + (px - 0.5) * 44;
      const cy = h * 0.45 + (py - 0.5) * 32;
      const baseR = Math.min(w, h) * 0.34;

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
    };

    if (reduced) {
      draw(0);
      return () => ro.disconnect();
    }

    let raf = 0;
    let alive = true;
    const tick = (ms: number) => {
      raf = 0;
      if (!alive || document.visibilityState !== 'visible') return;
      draw(ms);
      raf = requestAnimationFrame(tick);
    };
    const startLoop = () => {
      if (alive && document.visibilityState === 'visible' && !raf) {
        raf = requestAnimationFrame(tick);
      }
    };
    document.addEventListener('visibilitychange', startLoop);
    startLoop();
    window.addEventListener('pointermove', onPointer, { passive: true });
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      document.removeEventListener('visibilitychange', startLoop);
      ro.disconnect();
      window.removeEventListener('pointermove', onPointer);
    };
  }, [theme]);

  return (
    <canvas
      ref={ref}
      aria-hidden
      data-canvas-theme={theme}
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
