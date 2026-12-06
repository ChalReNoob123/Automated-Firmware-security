'use client';
import { useId } from 'react';

/**
 * SentinelForge bespoke cyber-hardware crest & luminous dual-tone lockup.
 * Uses deterministic React useId() prefixes so multiple logo instances on a
 * page never clash on SVG gradient IDs or mismatch SSR hydration.
 */
export function BrandMark({ size = 36 }: { size?: number }) {
  const uid = useId().replace(/:/g, '');
  const bgId = `sf-bg-${uid}`;
  const rimId = `sf-rim-${uid}`;
  const crownId = `sf-cr-${uid}`;
  const auraId = `sf-au-${uid}`;
  const sheenId = `sf-sh-${uid}`;

  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 64 64"
      fill="none"
      aria-hidden="true"
      className="sf-brand-svg"
      style={{ flexShrink: 0, display: 'block' }}
    >
      <defs>
        <linearGradient id={bgId} x1="4" y1="4" x2="60" y2="60" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#0d1936" />
          <stop offset="100%" stopColor="#030712" />
        </linearGradient>
        <linearGradient id={rimId} x1="10" y1="6" x2="54" y2="58" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#a5f3fc" />
          <stop offset="42%" stopColor="#22d3ee" />
          <stop offset="76%" stopColor="#818cf8" />
          <stop offset="100%" stopColor="#c084fc" />
        </linearGradient>
        <linearGradient id={crownId} x1="20" y1="22" x2="44" y2="33" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#a5f3fc" />
          <stop offset="50%" stopColor="#22d3ee" />
          <stop offset="100%" stopColor="#c084fc" />
        </linearGradient>
        <radialGradient id={auraId} cx="50%" cy="44%" r="50%">
          <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.48" />
          <stop offset="55%" stopColor="#a855f7" stopOpacity="0.18" />
          <stop offset="100%" stopColor="#020617" stopOpacity="0" />
        </radialGradient>
        <linearGradient id={sheenId} x1="12" y1="10" x2="44" y2="42" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.22" />
          <stop offset="45%" stopColor="#ffffff" stopOpacity="0" />
        </linearGradient>
      </defs>

      {/* Rounded obsidian sapphire housing */}
      <rect x="2" y="2" width="60" height="60" rx="16" fill={`url(#${bgId})`} stroke="rgba(103,232,249,0.28)" strokeWidth="1.35" />
      <circle cx="32" cy="30" r="24" fill={`url(#${auraId})`} />

      {/* Precision radar arc tick marks */}
      <path d="M18 10.5L21 12.5M46 10.5L43 12.5M32 4V7.2M32 56.8V60" stroke="#38bdf8" strokeOpacity="0.45" strokeWidth="1.4" strokeLinecap="round" />

      {/* Outer armored shield */}
      <path
        d="M32 7.5L51 15.8V31.4C51 43.1 42.9 52.1 32 56.6C21.1 52.1 13 43.1 13 31.4V15.8L32 7.5Z"
        fill="#071128"
        stroke={`url(#${rimId})`}
        strokeWidth="2.4"
        strokeLinejoin="round"
      />

      {/* Specular glass facet */}
      <path d="M32 7.5L51 15.8V28C41 22 25 22 13 31.4V15.8L32 7.5Z" fill={`url(#${sheenId})`} />

      {/* Inner bus ring */}
      <path
        d="M32 12.6L45.8 18.8V31C45.8 39.5 39.8 46.4 32 50.2C24.2 46.4 18.2 39.5 18.2 31V18.8L32 12.6Z"
        stroke="#67e8f9"
        strokeOpacity="0.34"
        strokeWidth="1.1"
      />

      {/* Hardware bus traces */}
      <path d="M13 23.5H18.2M13 30.5H18.2M45.8 23.5H51M45.8 30.5H51" stroke="#22d3ee" strokeOpacity="0.72" strokeWidth="1.6" strokeLinecap="round" />

      {/* Forged anvil crown + sentinel spearhead */}
      <path d="M21 24.5H43L38 31H26L21 24.5Z" fill={`url(#${crownId})`} />
      <path d="M26.2 33.8H37.8L32 44.8L26.2 33.8Z" fill="#f8fafc" fillOpacity="0.96" />

      {/* Keystone sentinel diamond */}
      <path d="M32 17L35.2 20.2L32 23.4L28.8 20.2Z" fill="#e0f2fe" />
    </svg>
  );
}

export default function BrandLogo({
  collapsed = false,
  size = 36,
}: {
  collapsed?: boolean;
  size?: number;
}) {
  return (
    <span className="sf-brand-lockup">
      <BrandMark size={size} />
      {!collapsed && (
        <span className="sf-brand-copy">
          <span className="sf-brand-title">
            <span className="sf-brand-text">
              <strong style={{ color: '#f8fafc', fontWeight: 800 }}>SENTINEL</strong>
              <strong className="sf-gradient-text" style={{ fontWeight: 800 }}>FORGE</strong>
            </span>
            <span className="sf-brand-ver" aria-hidden>
              V3
            </span>
          </span>
          <span className="sf-brand-sub">IOT FIRMWARE SECURITY OS</span>
        </span>
      )}
    </span>
  );
}
