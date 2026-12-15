'use client';
import { useEffect, useRef } from 'react';
import { usePathname } from 'next/navigation';
import { AnimatePresence, motion } from 'framer-motion';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';
import BrandLogo from './components/BrandLogo';

// Fullscreen workspace menu: 100% aligned with Nav.tsx GROUPS,
// WCAG 2.2 AA dialog semantics (focus placement, focus trap, Escape, restore).
const LINKS: [string, string, string][] = [
  ['Forge', '/', 'The full pipeline, live'],
  ['Dashboard', '/dashboard', 'Fleet posture & throughput'],
  ['Firmware Intake', '/intake', 'Upload & dissect binaries'],
  ['SIEM & Watchdog', '/telemetry', 'Hash-chain alerts, LB & self-scan'],
  ['Devices', '/devices', 'Auto-detected, then attested'],
  ['Device Lab', '/lab', 'Bench hardware & ADB'],
  ['Emulator', '/emulator', 'Boot · break · replay'],
  ['Attack Sim', '/attacks', 'Adversary emulation'],
  ['Endpoint Audit', '/audit', 'IoT posture & network flows'],
  ['CVE Radar', '/radar', 'CVE → verdict in minutes'],
  ['Reports', '/reports', 'Evidence, exported'],
  ['Copilot', '/copilot', 'Ask the engines'],
  ['Account', '/account', 'Sessions · keys · posture'],
];

export default function MenuOverlay({ open, onClose }: { open: boolean; onClose: () => void }) {
  const path = usePathname();
  const reduced = useSafeReducedMotion();
  const dialogRef = useRef<HTMLDivElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);

  useEffect(() => {
    if (!open) return;
    prevFocusRef.current = document.activeElement as HTMLElement | null;
    const focusTimer = window.setTimeout(() => closeRef.current?.focus(), 10);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])',
        );
        if (focusables.length === 0) return;
        const first = focusables[0];
        const last = focusables[focusables.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };

    document.addEventListener('keydown', onKeyDown);
    const prev = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    return () => {
      window.clearTimeout(focusTimer);
      document.removeEventListener('keydown', onKeyDown);
      document.body.style.overflow = prev;
      const opener = prevFocusRef.current;
      if (opener && typeof opener.focus === 'function') opener.focus();
    };
  }, [open, onClose]);

  const item = reduced
    ? { hidden: { opacity: 0 }, show: { opacity: 1, transition: { duration: 0 } } }
    : { hidden: { opacity: 0, y: 42 }, show: { opacity: 1, y: 0, transition: { duration: 0.45, ease: [0.22, 1, 0.36, 1] as const } } };

  return (
    <AnimatePresence>
      {open && (
        <motion.div
          ref={dialogRef}
          className="sf-menu"
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: reduced ? 0 : 0.25 }}
          role="dialog"
          aria-modal="true"
          aria-label="Workspace navigation index"
        >
          <div className="sf-menu-brand" style={{ position: 'absolute', top: 22, left: 26 }}>
            <BrandLogo size={30} />
          </div>
          <button ref={closeRef} type="button" className="sf-menu-close" onClick={onClose} aria-label="Close menu">
            CLOSE ✕
          </button>
          <motion.div
            className="sf-menu-inner"
            initial="hidden"
            animate="show"
            exit="hidden"
            variants={{ hidden: {}, show: { transition: { staggerChildren: reduced ? 0 : 0.04, delayChildren: reduced ? 0 : 0.06 } } }}
          >
            {LINKS.map(([label, href, desc], i) => (
              <motion.a
                key={href}
                href={href}
                onClick={onClose}
                className={`sf-menu-link${path === href ? ' on' : ''}`}
                aria-current={path === href ? 'page' : undefined}
                variants={item}
              >
                <span className="sf-menu-idx">{String(i + 1).padStart(2, '0')}</span>
                <span className="sf-menu-label">{label}</span>
                <span className="sf-menu-desc">{desc}</span>
              </motion.a>
            ))}
          </motion.div>
          <div className="sf-menu-foot">attestation-gated · isolated workloads · reproducible findings</div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
