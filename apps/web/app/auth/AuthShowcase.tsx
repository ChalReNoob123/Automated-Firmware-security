'use client';
import dynamic from 'next/dynamic';
import { memo, useState, type PointerEvent } from 'react';
import { motion } from 'framer-motion';
import ArtPanel from '../ArtPanel';
import { glassGlow } from '../components/ui';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { sfxSelect } from '../audio/sfx';

const Interactive3DModelStage = dynamic(() => import('../components/Interactive3DModelStage'), {
  loading: () => (
    <div className="sf-glass sf-3d-shell" style={{ height: 390, display: 'flex', alignItems: 'center', justifyContent: 'center', color: '#67e8f9', fontFamily: 'monospace', fontSize: 12 }}>
      Loading 3D Hardware Video Twin…
    </div>
  ),
});

export type AuthGuardItem = {
  id: string;
  icon: 'shield' | 'oauth' | 'refresh' | 'rbac' | 'partition' | 'mfa' | 'google' | 'siem';
  title: string;
  metric: string;
  desc: string;
};

type PlateOption = {
  id: string;
  label: string;
  src: string;
  tag: string;
  caption: string;
  sub: string;
};

const PLATES: readonly PlateOption[] = [
  {
    id: 'fido',
    label: 'FIDO2 + UEFI',
    src: '/devices/reel-6.jpg',
    tag: 'HARDWARE TOKEN + SPI',
    caption: 'Zero-Trust Key & UEFI Dock',
    sub: 'P-256 hardware key attestation paired with SPI NOR verification before workspace entry.',
  },
  {
    id: 'ecu',
    label: 'ECU Glitch Rig',
    src: '/devices/reel-4.jpg',
    tag: 'CAN-FD OPTICAL GLITCH',
    caption: 'Automotive ECU Fault-Injection',
    sub: '4.2ns crowbar glitch sweeps and cyan laser timing probes over exposed BGA pins.',
  },
  {
    id: 'enclave',
    label: 'Edge TPM 2.0',
    src: '/devices/reel-5.jpg',
    tag: 'AES-XTS SAPPHIRE VAULT',
    caption: 'Autonomous SoC Cryptographic Vault',
    sub: 'Measured PCR quotes and hardware-sealed keyring isolation for multi-tenant workspaces.',
  },
  {
    id: 'bench',
    label: 'Gateway PCB',
    src: '/devices/reel-1.jpg',
    tag: 'HARDWARE ROOT-OF-TRUST',
    caption: 'Industrial Hub & JTAG Isolation',
    sub: 'Every binary upload and UART probe session is cryptographically bound to your tenant session.',
  },
  {
    id: 'silicon',
    label: 'Silicon Die',
    src: '/devices/reel-2.jpg',
    tag: 'AES-256-GCM ENVELOPE',
    caption: 'Partitioned Keyring & Attestation',
    sub: 'Memory-held JWT access tokens and rotated refresh families isolate org keys across partitions.',
  },
  {
    id: 'rf',
    label: 'SDR RF Lab',
    src: '/devices/reel-3.jpg',
    tag: 'ZERO-TRUST TELEMETRY',
    caption: 'Edge WAF & Origin Hardening',
    sub: 'WebSocket origin checks, strict TLS pinning, and immutable SHA-256 audit chains protect every lab.',
  },
];

function GuardIcon({ kind, accent }: { kind: AuthGuardItem['icon']; accent: string }) {
  const common = { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', stroke: accent, strokeWidth: 1.85, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true as const };
  switch (kind) {
    case 'shield':
    case 'partition':
      return (
        <svg {...common}>
          <path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" />
          <path d="M9.5 12l1.8 1.8 3.6-3.8" />
        </svg>
      );
    case 'oauth':
    case 'google':
      return (
        <svg {...common}>
          <circle cx="12" cy="12" r="8.5" />
          <path d="M12 8v4l2.8 1.6" />
        </svg>
      );
    case 'refresh':
    case 'mfa':
      return (
        <svg {...common}>
          <rect x="5" y="11" width="14" height="9" rx="2.2" />
          <path d="M8 11V7.5a4 4 0 0 1 8 0V11" />
          <circle cx="12" cy="15.5" r="1" fill={accent} />
        </svg>
      );
    case 'rbac':
    case 'siem':
    default:
      return (
        <svg {...common}>
          <path d="M4 17l5-5 4 3 7-8" />
          <path d="M16 7h4v4" />
        </svg>
      );
  }
}

function AuthShowcaseInner({
  mode,
  guards,
}: {
  mode: 'login' | 'signup';
  guards: readonly AuthGuardItem[];
}) {
  const reduced = useSafeReducedMotion();
  const [view, setView] = useState<'video3d' | 'canvas' | 'hardware'>('video3d');
  const [plateIdx, setPlateIdx] = useState(mode === 'login' ? 0 : 1);
  const [activeGuard, setActiveGuard] = useState(0);

  const accent = mode === 'login' ? '#22d3ee' : '#c084fc';
  const accentSoft = mode === 'login' ? '#67e8f9' : '#d8b4fe';
  const plate = PLATES[plateIdx] ?? PLATES[0];
  const selectedGuard = guards[activeGuard] ?? guards[0];

  const handleTiltMove = (e: PointerEvent<HTMLDivElement>) => {
    glassGlow(e);
    if (reduced) return;
    const el = e.currentTarget;
    const rect = el.getBoundingClientRect();
    const nx = (e.clientX - rect.left) / rect.width - 0.5;
    const ny = (e.clientY - rect.top) / rect.height - 0.5;
    el.style.setProperty('--rx', `${(-ny * 5.5).toFixed(2)}deg`);
    el.style.setProperty('--ry', `${(nx * 6.5).toFixed(2)}deg`);
  };

  const resetTilt = (e: PointerEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    el.style.setProperty('--rx', '0deg');
    el.style.setProperty('--ry', '0deg');
  };

  return (
    <motion.div
      initial={false}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
      style={{ display: 'flex', flexDirection: 'column', gap: 14 }}
    >
      {/* Interactive Stage Header Bar */}
      <div className="sf-auth-stage-head">
        <div className="sf-auth-stage-badge">
          <span className="sf-dot-live" aria-hidden="true" />
          <span>{mode === 'login' ? 'ZERO-TRUST GATE · IAD1' : 'ORG PROVISIONING MATRIX'}</span>
        </div>
        <div className="sf-auth-stage-tabs" role="tablist" aria-label="Visual preview mode">
          <button
            type="button"
            role="tab"
            aria-selected={view === 'video3d'}
            className={view === 'video3d' ? 'active' : ''}
            onClick={() => {
              sfxSelect();
              setView('video3d');
            }}
          >
            3D Video Twin
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === 'hardware'}
            className={view === 'hardware' ? 'active' : ''}
            onClick={() => {
              sfxSelect();
              setView('hardware');
            }}
          >
            6× Hardware Plates
          </button>
          <button
            type="button"
            role="tab"
            aria-selected={view === 'canvas'}
            className={view === 'canvas' ? 'active' : ''}
            onClick={() => {
              sfxSelect();
              setView('canvas');
            }}
          >
            Aurora Shield
          </button>
        </div>
      </div>

      {/* Primary Visual Stage */}
      {view === 'video3d' ? (
        <Interactive3DModelStage
          compact
          defaultIndex={mode === 'login' ? 5 : 4}
          heading={mode === 'login' ? 'Zero-Trust Hardware 3D Video Twin' : 'Enclave & Fault-Injection 3D Video Twin'}
        />
      ) : view === 'canvas' ? (
        <div className="sf-auth-stage-frame" onPointerMove={handleTiltMove} onPointerLeave={resetTilt}>
          <div className="sf-auth-reticle" aria-hidden="true">
            <i className="tl" />
            <i className="tr" />
            <i className="bl" />
            <i className="br" />
          </div>
          <ArtPanel variant={mode === 'login' ? 'fluid' : 'holo'} height={340} className="sf-auth-art">
            <div className="sf-auth-hud-chip">
              <span>{mode === 'login' ? 'TLS 1.3 · P-256 ECDHE' : 'SHA-256 · TENANT SEALED'}</span>
            </div>
            <div className="sf-caption-eyebrow">
              {mode === 'login' ? 'OPERATIONS CONSOLE' : 'DIGITAL TWIN STANDBY'}
            </div>
            <div className="sf-caption-title">
              {mode === 'login' ? 'Your session, your tenancy' : 'The twin awaits your first device'}
            </div>
            <div className="sf-caption-sub">
              {mode === 'login'
                ? 'Strict cross-tenant isolation, WebSocket origin validation, and cryptographic SIEM audit trails protect every device session.'
                : 'Provision your workspace, verify hardware attestations, and analyze binaries with decompression-bomb & backdoor defenses.'}
            </div>
          </ArtPanel>
        </div>
      ) : (
        <div
          className="sf-auth-plate-tilt sf-glass"
          onPointerMove={handleTiltMove}
          onPointerLeave={resetTilt}
        >
          <img
            src={plate.src}
            alt={plate.caption}
            className="sf-auth-plate-img"
            decoding="async"
            loading="eager"
          />
          <div className="sf-auth-plate-scrim" />
          {!reduced && <div className="sf-auth-scanline" aria-hidden="true" />}
          <div className="sf-auth-reticle" aria-hidden="true">
            <i className="tl" />
            <i className="tr" />
            <i className="bl" />
            <i className="br" />
          </div>
          <div className="sf-auth-plate-meta">
            <div className="sf-auth-plate-pills">
              {PLATES.map((p, idx) => (
                <button
                  key={p.id}
                  type="button"
                  className={idx === plateIdx ? 'active' : ''}
                  onClick={() => {
                    sfxSelect();
                    setPlateIdx(idx);
                  }}
                >
                  {p.label}
                </button>
              ))}
            </div>
            <div style={{ marginTop: 'auto' }}>
              <div className="sf-caption-eyebrow">{plate.tag}</div>
              <div className="sf-caption-title" style={{ fontSize: 21 }}>{plate.caption}</div>
              <div className="sf-caption-sub" style={{ fontSize: 13 }}>{plate.sub}</div>
            </div>
          </div>
        </div>
      )}

      {/* Interactive 4-Guard Security Architecture Matrix */}
      <div className="sf-auth-guards">
        {guards.map((guard, idx) => {
          const isActive = idx === activeGuard;
          return (
            <button
              key={guard.id}
              type="button"
              onClick={() => {
                sfxSelect();
                setActiveGuard(idx);
              }}
              onPointerMove={glassGlow}
              className={`sf-glass sf-auth-guard-card ${isActive ? 'active' : ''}`}
              aria-pressed={isActive}
            >
              <div className="sf-auth-guard-top">
                <span className="sf-auth-guard-icon" style={{ borderColor: isActive ? accent : 'rgba(148,163,184,0.22)' }}>
                  <GuardIcon kind={guard.icon} accent={isActive ? accentSoft : '#94a3b8'} />
                </span>
                <span className="sf-auth-guard-metric" style={{ color: isActive ? accentSoft : '#64748b' }}>
                  {guard.metric}
                </span>
              </div>
              <div className="sf-auth-guard-title" style={{ color: isActive ? '#f8fafc' : accentSoft }}>
                {guard.title}
              </div>
              <div className="sf-auth-guard-desc">{guard.desc}</div>
            </button>
          );
        })}
      </div>

      {/* Selected Guarantee Detail Strip */}
      <div className="sf-auth-guarantee-strip">
        <span className="sf-auth-guarantee-kicker" style={{ color: accentSoft }}>
          ACTIVE CONTROL · {selectedGuard.metric}
        </span>
        <span className="sf-auth-guarantee-text">{selectedGuard.desc}</span>
      </div>
    </motion.div>
  );
}

const AuthShowcase = memo(AuthShowcaseInner);
export default AuthShowcase;
