'use client';
import { useEffect, useMemo, useRef, useState } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { AnimatePresence, motion } from 'framer-motion';
import { useSafeReducedMotion } from './lib/useSafeReducedMotion';
import BrandLogo from './components/BrandLogo';

// Fullscreen workspace menu: 100% aligned with Nav.tsx GROUPS,
// WCAG 2.2 AA dialog semantics (focus placement, focus trap, Escape, restore).
const LINKS: [string, string, string][] = [
  ['Forge', '/', 'Platform architecture and live capability overview'],
  ['Dashboard', '/dashboard', 'Fleet posture, findings triage, and device metrics'],
  ['Firmware Intake', '/intake', 'Upload images for SHA-256 sealing, ELF audit, and SBOM parsing'],
  ['SIEM & Watchdog', '/telemetry', 'Immutable hash-chain alerts, load balancer, and 24/7 self-scan'],
  ['Devices', '/devices', 'Hardware discovery and signed test attestation registry'],
  ['Device Lab', '/lab', 'ADB, serial, and runtime hardware fault inspection'],
  ['Emulator', '/emulator', 'Isolated QEMU twin boot, state snapshots, and crash replay'],
  ['Attack Sim', '/attacks', 'Safe internal adversary scenarios and twin boundary probes'],
  ['Playbooks & CLI', '/attacks/playbooks', 'Interactive attack walkthroughs and manual CLI/API commands'],
  ['Endpoint Audit', '/audit', 'IoT port exposure, TLS cipher hygiene, and flow anomalies'],
  ['CVE Radar', '/radar', 'NVD 2.0 matching, online CVE lookup, and Ed25519 patch diffing'],
  ['Reports', '/reports', 'Assurance dossiers, CycloneDX VEX 1.5, and A4 PDF export'],
  ['ML Detector', '/ml', 'Real-time ML vulnerability detection, SSE alerts, and 3D glTF UI gallery'],
  ['Defense Grid', '/defense', 'Blockchain quorum ledger, AI node isolation, anti-RE vault, and puzzle tarpit'],
  ['Copilot', '/copilot', 'Playbook automation and interactive module runbooks'],
  ['Account', '/account', 'Operator credentials, MFA enrollment, and role management'],
];

export default function MenuOverlay({ open, onClose }: { open: boolean; onClose: () => void }) {
  const path = usePathname();
  const router = useRouter();
  const reduced = useSafeReducedMotion();
  const dialogRef = useRef<HTMLDivElement>(null);
  const searchRef = useRef<HTMLInputElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const prevFocusRef = useRef<HTMLElement | null>(null);
  const [query, setQuery] = useState('');

  const filteredLinks = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return LINKS;
    return LINKS.filter(
      ([label, href, desc]) =>
        label.toLowerCase().includes(q) || href.toLowerCase().includes(q) || desc.toLowerCase().includes(q),
    );
  }, [query]);

  useEffect(() => {
    if (!open) {
      setQuery('');
      return;
    }
    prevFocusRef.current = document.activeElement as HTMLElement | null;
    const focusTimer = window.setTimeout(() => (searchRef.current ?? closeRef.current)?.focus(), 10);

    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
        return;
      }
      if (e.key === 'Tab' && dialogRef.current) {
        const focusables = dialogRef.current.querySelectorAll<HTMLElement>(
          'a[href], input:not([disabled]), button:not([disabled]), [tabindex]:not([tabindex="-1"])',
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
          initial={reduced ? false : { opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={reduced ? undefined : { opacity: 0 }}
          transition={{ duration: reduced ? 0 : 0.25 }}
          role="dialog"
          aria-modal="true"
          aria-label="Workspace navigation index"
        >
          <div className="sf-menu-brand" style={{ position: 'absolute', top: 22, left: 26 }}>
            <BrandLogo size={30} />
          </div>
          <button ref={closeRef} type="button" className="sf-menu-close" onClick={onClose} aria-label="Close menu">
            CLOSE · ESC
          </button>
          <div className="sf-menu-search-bar">
            <input
              ref={searchRef}
              type="search"
              className="sf-menu-search"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && filteredLinks[0]) {
                  e.preventDefault();
                  onClose();
                  router.push(filteredLinks[0][1]);
                }
              }}
              placeholder="Jump to workspace, tool, or security audit (Ctrl/⌘ + K)…"
              aria-label="Filter workspaces"
            />
          </div>
          <motion.div
            className="sf-menu-inner"
            initial="hidden"
            animate="show"
            exit="hidden"
            variants={{ hidden: {}, show: { transition: { staggerChildren: reduced ? 0 : 0.04, delayChildren: reduced ? 0 : 0.06 } } }}
          >
            {filteredLinks.map(([label, href, desc], i) => (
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
            {filteredLinks.length === 0 && (
              <p style={{ color: '#94a3b8', fontSize: 13.5, padding: '18px 4px' }}>
                No workspace matches &ldquo;{query}&rdquo;.
              </p>
            )}
          </motion.div>
          <div className="sf-menu-foot">Attestation-gated hardware &amp; firmware security workbench · Ctrl/⌘+K Palette · Enter to jump</div>
        </motion.div>
      )}
    </AnimatePresence>
  );
}
