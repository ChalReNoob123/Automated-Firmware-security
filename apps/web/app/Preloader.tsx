'use client';
import { useEffect, useState } from 'react';
import { AnimatePresence, motion } from 'framer-motion';
import { sfxBlip } from './audio/sfx';
import { BrandMark } from './components/BrandLogo';

// Lusion-style preloader: fullscreen calibration overlay with a live counter,
// cycling boot status and a scan sweep, shown ONCE per browser session (full
// page loads happen on every nav — a preloader on each would be hostile).
// Skipped entirely for reduced-motion users and unblocked after ~3.5s in case
// `load` stalls.

const STATUS = [
  'MOUNTING DEVICE TREE',
  'SPINNING UP DIGITAL TWIN',
  'LINKING MCP ENGINES',
  'CALIBRATING PREDICTIVE ENGINES',
  'SEALING ATTESTATION CHAIN',
];

export default function Preloader() {
  const [show, setShow] = useState(false);
  const [n, setN] = useState(0);
  const [s, setS] = useState(0);

  useEffect(() => {
    try {
      if (sessionStorage.getItem('sf_preloaded')) return;
      sessionStorage.setItem('sf_preloaded', '1');
      if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
      setShow(true);
    } catch {
      setShow(true);
    }
  }, []);

  useEffect(() => {
    if (!show) return;
    let hideTimer = 0;
    let alive = true;
    const t0 = performance.now();
    // Non-blocking calibration sequence updated every ~60ms instead of flooding
    // React with 120Hz state commits while WebGL shaders compile.
    const iv = window.setInterval(() => {
      if (!alive) return;
      const elapsed = performance.now() - t0;
      const pct = Math.min(99, Math.round((elapsed / 780) * 99));
      setN(pct);
      setS(Math.min(STATUS.length - 1, Math.floor((pct / 100) * STATUS.length)));
      if (elapsed >= 780 && (document.readyState === 'complete' || elapsed > 1400)) {
        window.clearInterval(iv);
        setN(100);
        setS(STATUS.length - 1);
        sfxBlip(340, 980, 0.2, 0.024);
        hideTimer = window.setTimeout(() => {
          if (alive) setShow(false);
        }, 200);
      }
    }, 60);
    return () => {
      alive = false;
      window.clearTimeout(hideTimer);
      window.clearInterval(iv);
    };
  }, [show]);

  return (
    <AnimatePresence>
      {show && (
        <motion.div
          className="sf-preloader"
          exit={{ y: '-100%' }}
          transition={{ duration: 0.65, ease: [0.76, 0, 0.24, 1] }}
          style={{ pointerEvents: 'none' }}
          aria-hidden
        >
          <div className="sf-pre-scan" />
          <div style={{ marginBottom: 14 }}>
            <BrandMark size={48} />
          </div>
          <div className="sf-pre-word">
            SENTINELFORGE <span>v3</span>
          </div>
          <div className="sf-pre-status">{STATUS[s]}</div>
          <div className="sf-pre-bar">
            <span style={{ width: `${n}%` }} />
          </div>
          <div className="sf-pre-n">{n}</div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
