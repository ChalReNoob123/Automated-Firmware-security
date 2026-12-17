'use client';
import { motion } from 'framer-motion';
import type { CSSProperties, ReactNode } from 'react';

// Round 15: the site-wide glass spotlight rides React's own delegated events.
// The old round-9 design used a document-level listener (PointerGlow.tsx) that
// fired as soon as the layout hydrated and could then write --gx/--gy into
// .sf-glass elements of NOT-YET-HYDRATED components (streamed boundaries,
// late chunks) — React then saw mutated server HTML and logged a hydration
// mismatch (user-reported). React synthetic handlers only dispatch through
// hydrated fibers, so this whole failure class is gone. Perf profile is the
// same: one native pointermove listener total (React root delegation), zero
// per-card listeners, no re-renders.
// Zero-reflow glass spotlight: caches each hovered container's DOMRect in a WeakMap
// (220ms TTL, invalidated on scroll/resize) and batches --gx/--gy property writes inside
// a single requestAnimationFrame tick so 120Hz hover tracking never forces layout reflows.
const glowRectCache = new WeakMap<HTMLElement, { rect: DOMRect; ts: number }>();
const glowPendingCoords = new WeakMap<HTMLElement, { x: number; y: number }>();
const glowScheduled = new WeakSet<HTMLElement>();
let glowInvalidatedAt = 0;
let glowListenersBound = false;

function ensureGlowListeners() {
  if (glowListenersBound || typeof window === 'undefined') return;
  glowListenersBound = true;
  const invalidate = () => {
    glowInvalidatedAt = performance.now();
  };
  window.addEventListener('scroll', invalidate, { passive: true, capture: true });
  window.addEventListener('resize', invalidate, { passive: true });
}

/**
 * Shared zero-reflow bounding-box cache (220ms TTL, passively invalidated on scroll/resize).
 */
export function getCachedRect(el: HTMLElement): DOMRect {
  ensureGlowListeners();
  const now = performance.now();
  const cached = glowRectCache.get(el);
  if (cached && cached.ts > glowInvalidatedAt && now - cached.ts < 220) {
    return cached.rect;
  }
  const rect = el.getBoundingClientRect();
  glowRectCache.set(el, { rect, ts: now });
  return rect;
}

export function glassGlow(e: React.PointerEvent<HTMLElement>) {
  const el = e.currentTarget;
  const r = getCachedRect(el);
  glowPendingCoords.set(el, { x: e.clientX - r.left, y: e.clientY - r.top });
  if (glowScheduled.has(el)) return;
  glowScheduled.add(el);
  requestAnimationFrame(() => {
    glowScheduled.delete(el);
    const coords = glowPendingCoords.get(el);
    if (!coords) return;
    el.style.setProperty('--gx', `${coords.x}px`);
    el.style.setProperty('--gy', `${coords.y}px`);
  });
}

// Shared rich kit — one visual language for every operations page.
export function Card({ children, style }: { children: ReactNode; style?: CSSProperties }) {
  return (
    <motion.div
      initial={false}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
      className="sf-glass"
      onPointerMove={glassGlow}
      style={{
        borderRadius: 18,
        padding: 22,
        boxShadow: 'inset 0 1px 0 rgba(226,232,240,0.12), 0 20px 50px rgba(2,6,23,0.45)',
        ...style,
      }}
    >
      {children}
    </motion.div>
  );
}

export function Eyebrow({ children }: { children: ReactNode }) {
  return <p className="sf-eyebrow">{children}</p>;
}

export function Badge({ tone, children }: { tone: 'cyan' | 'rose' | 'amber' | 'green' | 'violet' | 'gray'; children: ReactNode }) {
  const map: Record<string, string> = {
    cyan: 'rgba(34,211,238,0.12)|rgba(34,211,238,0.35)|#a5f3fc',
    rose: 'rgba(244,63,94,0.12)|rgba(244,63,94,0.4)|#fca5a5',
    amber: 'rgba(245,158,11,0.12)|rgba(245,158,11,0.4)|#fcd34d',
    green: 'rgba(52,211,153,0.12)|rgba(52,211,153,0.4)|#6ee7b7',
    violet: 'rgba(168,85,247,0.14)|rgba(168,85,247,0.4)|#d8b4fe',
    gray: 'rgba(148,163,184,0.12)|rgba(148,163,184,0.35)|#cbd5e1',
  };
  const [bg, border, color] = map[tone].split('|');
  return (
    <span style={{ background: bg, border: `1px solid ${border}`, color, borderRadius: 999, padding: '4px 12px', fontSize: 12, fontWeight: 700, whiteSpace: 'nowrap' }}>
      {children}
    </span>
  );
}

export function Stat({ label, value, sub }: { label: string; value: ReactNode; sub?: string }) {
  return (
    <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 16, padding: '16px 18px 14px', minWidth: 150, flex: '1 1 150px', position: 'relative', overflow: 'hidden' }}>
      <div style={{ position: 'absolute', top: 0, left: 18, right: 18, height: 2, borderRadius: 2, background: 'linear-gradient(90deg,#22d3ee,#a855f7)', opacity: 0.85 }} />
      <div style={{ position: 'absolute', top: -30, right: -30, width: 90, height: 90, borderRadius: '50%', background: 'radial-gradient(circle, rgba(34,211,238,0.14), transparent 70%)', pointerEvents: 'none' }} />
      <div style={{ fontSize: 11, letterSpacing: 2, color: '#9fb2c9', fontWeight: 600 }}>{label}</div>
      <div className="sf-gradient-text" style={{ fontSize: 27, fontWeight: 800, marginTop: 3, letterSpacing: -0.5, fontVariantNumeric: 'tabular-nums' }}>{value}</div>
      {sub && <div style={{ fontSize: 12, color: '#cbd5e1', marginTop: 3 }}>{sub}</div>}
    </div>
  );
}

export function Empty({ title, hint }: { title: string; hint: string }) {
  return (
    <div style={{ border: '1px dashed rgba(255,255,255,0.16)', borderRadius: 14, padding: 26, textAlign: 'center' }}>
      <div style={{ color: '#f1f5f9', fontWeight: 700 }}>{title}</div>
      <div style={{ color: '#9fb2c9', fontSize: 13.5, marginTop: 4, lineHeight: 1.55 }}>{hint}</div>
    </div>
  );
}

export function Code({ children }: { children: ReactNode }) {
  return (
    <code style={{ background: 'rgba(0,0,0,0.5)', border: '1px solid rgba(255,255,255,0.1)', borderRadius: 6, padding: '1px 7px', fontSize: 12.5, color: '#a5f3fc', fontFamily: 'ui-monospace, Menlo, Consolas, monospace' }}>
      {children}
    </code>
  );
}
