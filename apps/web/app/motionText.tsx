'use client';
import { useEffect, useRef, useState, type CSSProperties } from 'react';
import { motion, type Variants } from 'framer-motion';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';

// Motion-text kit for the story acts: a terminal-style decode for eyebrows and
// word-by-word blur-up reveals for titles. Both collapse to plain text under
// prefers-reduced-motion, and DecodeText only ever runs while `active`.

const GLYPHS = '01<>#$%&*+=/\\|ABCDEF';

export function DecodeText({
  text,
  active,
  className,
  style,
}: {
  text: string;
  active: boolean;
  className?: string;
  style?: CSSProperties;
}) {
  const [out, setOut] = useState(text);
  const raf = useRef(0);

  useEffect(() => {
    if (!active) {
      setOut(text);
      return;
    }
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const t0 = performance.now();
    let lastStep = -44;
    const D = 780;
    const tick = (t: number) => {
      const k = Math.min(1, (t - t0) / D);
      if (k >= 1 || t - lastStep >= 44) {
        lastStep = t;
        const n = Math.floor(text.length * k);
        let s = text.slice(0, n);
        for (let i = n; i < text.length; i++) {
          const c = text[i];
          s += c === ' ' || c === '·' ? c : GLYPHS[(Math.random() * GLYPHS.length) | 0];
        }
        setOut(k >= 1 ? text : s);
      }
      if (k < 1) raf.current = requestAnimationFrame(tick);
    };
    raf.current = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf.current);
  }, [active, text]);

  return (
    <p className={className} style={style}>
      <span aria-hidden="true">{out}</span>
      <span className="sf-sr-only">{text}</span>
    </p>
  );
}

const wordV: Variants = {
  hidden: { opacity: 0, y: 14 },
  show: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.48, ease: [0.22, 1, 0.36, 1] },
  },
};

// Title reveal: each word carries its own gradient clip + compositor-only lift
// (avoids animating CSS blur across multiple word layers).
export function SplitWords({
  text,
  className,
  as = 'h2',
}: {
  text: string;
  className?: string;
  as?: 'h1' | 'h2';
}) {
  const reduced = useSafeReducedMotion();
  const words = text.split(' ');
  const inner = (
    <>
      {words.map((w, i) => (
        <motion.span
          key={`${w}-${i}`}
          variants={wordV}
          aria-hidden="true"
          className="sf-gradient-text"
          style={{ display: 'inline-block', willChange: 'transform, opacity' }}
        >
          {w}
          {i < words.length - 1 ? '\u00A0' : ''}
        </motion.span>
      ))}
    </>
  );
  if (reduced) {
    return as === 'h1' ? <h1 className={className}>{text}</h1> : <h2 className={className}>{text}</h2>;
  }
  return as === 'h1' ? (
    <h1 className={className} aria-label={text}>
      {inner}
    </h1>
  ) : (
    <h2 className={className} aria-label={text}>
      {inner}
    </h2>
  );
}
