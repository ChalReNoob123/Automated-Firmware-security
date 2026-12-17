'use client';
import { motion, useScroll, useSpring } from 'framer-motion';
import { useHydrated } from './lib/useHydrated';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';

// Thin reading-progress bar aligned with the active workspace shell.
// Hydration-gated so restored browser scroll positions never cause SSR/client
// transform hydration mismatches.
export default function ScrollProgress() {
  const mounted = useHydrated();
  const reduced = useSafeReducedMotion();
  const { scrollYProgress } = useScroll();
  const scaleX = useSpring(scrollYProgress, { stiffness: 140, damping: 30, mass: 0.35 });
  if (!mounted || reduced) return null;
  return (
    <motion.div
      aria-hidden
      className="sf-scroll-progress"
      style={{
        position: 'fixed',
        top: 0,
        right: 0,
        height: 3,
        zIndex: 45,
        transformOrigin: '0% 50%',
        scaleX,
        background: 'linear-gradient(90deg, #22d3ee, #a855f7)',
        boxShadow: '0 0 14px rgba(34, 211, 238, 0.5)',
        pointerEvents: 'none',
      }}
    />
  );
}
