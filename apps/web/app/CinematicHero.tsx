'use client';
import { useEffect, useRef, useState } from 'react';
import { motion, useScroll, useTransform } from 'framer-motion';
import HeroScene from './HeroScene';
import { CountUp } from './motionKit';

// Full-viewport cinematic hero: live 3D scene, staged title reveal, live stat chips
// (from the API when running; static fleet aggregates otherwise), dual CTAs.
import { API_URL } from './lib/auth';

function useStats() {
  const [stats, setStats] = useState({ modules: 13, engines: 11, mcp: 7, stages: 8 });
  useEffect(() => {
    let live = true;
    (async () => {
      try {
        const [caps, mods] = await Promise.all([
          fetch(`${API_URL}/v1/capabilities`, { signal: AbortSignal.timeout(10000) }).then((r) => (r.ok ? r.json() : null)),
          fetch(`${API_URL}/v1/modules`, { signal: AbortSignal.timeout(10000) }).then((r) => (r.ok ? r.json() : null)),
        ]);
        if (live)
          setStats({
            modules: mods?.modules?.length ?? 13,
            engines: caps?.engines?.length ?? 11,
            mcp: 7,
            stages: 8,
          });
      } catch {
        /* offline / signed-out — static aggregates stand in (no console noise) */
      }
    })();
    return () => {
      live = false;
    };
  }, []);
  return stats;
}

const container = { hidden: {}, show: { transition: { staggerChildren: 0.12, delayChildren: 0.25 } } };
const item = { hidden: { opacity: 0, y: 34, filter: 'blur(8px)' }, show: { opacity: 1, y: 0, filter: 'blur(0px)', transition: { duration: 0.9, ease: [0.22, 1, 0.36, 1] as const } } };

export default function CinematicHero() {
  const stats = useStats();
  const headerRef = useRef<HTMLDivElement>(null);
  const [immobile, setImmobile] = useState(false);
  useEffect(() => {
    setImmobile(window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }, []);
  // Scroll-linked depth: the hero sinks/blurs as the page scrolls away — the
  // 3D scene becomes a fading backdrop instead of a hard cut to content.
  const { scrollYProgress } = useScroll({ target: headerRef, offset: ['start start', 'end start'] });
  const sinkY = useTransform(scrollYProgress, [0, 1], [0, 110]);
  const fade = useTransform(scrollYProgress, [0, 0.75], [1, 0]);
  const blurPx = useTransform(scrollYProgress, [0, 0.8], [0, 12]);
  const blurFilter = useTransform(blurPx, (v) => `blur(${v.toFixed(2)}px)`);
  const depthStyle = immobile ? undefined : { y: sinkY, opacity: fade, filter: blurFilter };
  const chips = [
    { v: stats.modules, l: 'PLATFORM MODULES' },
    { v: stats.engines, l: 'ANALYSIS ENGINES' },
    { v: stats.mcp, l: 'MCP SERVERS' },
    { v: stats.stages, l: 'PIPELINE STAGES' },
  ];
  return (
    <header ref={headerRef} style={{ position: 'relative', height: '94vh', minHeight: 620, overflow: 'hidden' }}>
      <HeroScene />
      <div className="sf-hero-vignette" style={{ position: 'absolute', inset: 0, pointerEvents: 'none' }} />
      <motion.div style={{ position: 'absolute', inset: 0, zIndex: 2, pointerEvents: 'none', ...depthStyle }}>
      <motion.div
        variants={container}
        initial="hidden"
        animate="show"
        style={{ pointerEvents: 'auto', height: '100%', maxWidth: 1100, margin: '0 auto', padding: '0 32px', display: 'flex', flexDirection: 'column', justifyContent: 'center' }}
      >
        <motion.p variants={item} style={{ color: '#22d3ee', letterSpacing: 4.5, fontSize: 12.5, fontWeight: 600, margin: 0 }}>
          SENTINELFORGE v3 · HARDWARE &amp; FIRMWARE SECURITY
        </motion.p>
        <motion.h1 variants={item} className="sf-gradient-text sf-shimmer" style={{ fontSize: 'clamp(42px, 7.2vw, 90px)', lineHeight: 1.03, margin: '14px 0', fontWeight: 800, letterSpacing: -2 }}>
          Dissect firmware.<br />Verify every fault.
        </motion.h1>
        <motion.p variants={item} style={{ color: '#cbd5e1', fontSize: 'clamp(15px, 1.9vw, 18.5px)', maxWidth: 640, lineHeight: 1.65 }}>
          Static binary dissection, symbolic taint verification, QEMU digital twin replay, and live NVD/CVE intelligence—executed under cryptographic authorization.
        </motion.p>
        <motion.div variants={item} style={{ display: 'flex', gap: 14, marginTop: 28, flexWrap: 'wrap' }}>
          <a className="sf-btn-primary" href="/intake">Ingest Firmware</a>
          <a className="sf-btn-ghost" href="/attacks/playbooks">Explore Attack Playbooks &amp; CLI</a>
        </motion.div>
        <motion.div variants={item} style={{ display: 'flex', gap: 10, marginTop: 30, flexWrap: 'wrap' }}>
          {chips.map((c) => (
            <span key={c.l} className="sf-chip" style={{ color: '#a5f3fc' }}>
              <CountUp to={c.v} /> {c.l}
            </span>
          ))}
        </motion.div>
      </motion.div>
      </motion.div>
      <div className="sf-scroll-cue" style={{ position: 'absolute', bottom: 22, left: '50%', marginLeft: -12, zIndex: 2, color: '#22d3ee', fontSize: 22 }}>
        ▾
      </div>
    </header>
  );
}
