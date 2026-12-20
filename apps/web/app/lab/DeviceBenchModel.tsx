'use client';
import { memo, type ReactNode } from 'react';
import type { DeviceKindMeta } from './deviceClassifier';

// Per-device-class bench model (round 37).
//
// Draws an actual model of the connected device class — mouse, keyboard,
// camera, gateway, storage dongle, UART bridge, Wi-Fi NIC, BLE peripheral —
// instead of dressing every target up as a Pixel phone. Pure inline SVG: no
// canvas, no WebGL, no rAF, so it costs nothing while the bench is idle and
// stays crisp at any DPI. The scanline + status LEDs animate only through CSS
// and only when the bench is powered on and motion is allowed.

type Props = {
  meta: DeviceKindMeta;
  power: 'off' | 'booting' | 'on';
  label: string;
  transportLabel: string;
  statusLabel: string;
  reduced: boolean;
  /** Real detected identity of the attached hardware (never synthesized). */
  identity?: {
    name?: string | null;
    vid?: string | null;
    pid?: string | null;
    manufacturer?: string | null;
    serial?: string | null;
    source?: string | null;
  } | null;
};

function DeviceBenchModelInner({ meta, power, label, transportLabel, statusLabel, reduced, identity }: Props) {
  const c = meta.accent;
  const live = power === 'on';
  const boot = power === 'booting';
  const W = 320;
  const H = 228;
  const body = '#0b1120';
  const bodyEdge = '#1e293b';
  const led = live ? c : '#1f2937';

  const idBits: string[] = [];
  if (identity?.vid && identity?.pid) idBits.push(`${identity.vid}:${identity.pid}`);
  if (identity?.manufacturer) idBits.push(identity.manufacturer);
  if (identity?.serial) idBits.push(`SN ${identity.serial}`);
  if (identity?.source) idBits.push(identity.source.toUpperCase());
  const identityLine = idBits.join(' · ');

  const shell = (children: ReactNode, extra?: ReactNode) => (
    <svg
      viewBox={`0 0 ${W} ${H}`}
      role="img"
      aria-label={`${label} bench model`}
      data-model-shape={meta.model}
      data-extruded="true"
      style={{ width: '100%', height: 'auto', display: 'block' }}
    >
      <defs>
        <linearGradient id={`sf-bm-body-${meta.kind}`} x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stopColor="#111c31" />
          <stop offset="55%" stopColor="#0d1629" />
          <stop offset="100%" stopColor={body} />
        </linearGradient>
        <radialGradient id={`sf-bm-lens-${meta.kind}`} cx="0.5" cy="0.5" r="0.5">
          <stop offset="0%" stopColor="#020409" />
          <stop offset="70%" stopColor="#060b16" />
          <stop offset="100%" stopColor={bodyEdge} />
        </radialGradient>
        <linearGradient id={`sf-bm-floor-${meta.kind}`} x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor={c} stopOpacity="0.28" />
          <stop offset="55%" stopColor="#0b1222" stopOpacity="0.85" />
          <stop offset="100%" stopColor="#05080f" stopOpacity="0.95" />
        </linearGradient>
        <linearGradient id={`sf-bm-edge-${meta.kind}`} x1="0" y1="0" x2="1" y2="0">
          <stop offset="0%" stopColor={c} stopOpacity="0.9" />
          <stop offset="100%" stopColor={c} stopOpacity="0.15" />
        </linearGradient>
        <linearGradient id={`sf-bm-sheen-${meta.kind}`} x1="0" y1="0" x2="0.7" y2="1">
          <stop offset="0%" stopColor="#ffffff" stopOpacity="0.16" />
          <stop offset="45%" stopColor="#ffffff" stopOpacity="0.02" />
          <stop offset="100%" stopColor="#000000" stopOpacity="0.25" />
        </linearGradient>
        <pattern id={`sf-bm-grid-${meta.kind}`} width="18" height="18" patternUnits="userSpaceOnUse" patternTransform="skewX(-32) scale(1 0.55)">
          <path d="M18 0H0V18" fill="none" stroke={c} strokeOpacity="0.16" strokeWidth="1" />
        </pattern>
        <filter id={`sf-bm-depth-${meta.kind}`} x="-12%" y="-12%" width="130%" height="135%">
          <feOffset in="SourceAlpha" dx="5" dy="8" result="off" />
          <feFlood floodColor="#000000" floodOpacity="0.6" result="dark" />
          <feComposite in="dark" in2="off" operator="in" result="shade" />
          <feColorMatrix in="off" type="matrix" values="0 0 0 0 0.04  0 0 0 0 0.08  0 0 0 0 0.14  0 0 0 0.75 0" result="wall" />
          <feMerge>
            <feMergeNode in="wall" />
            <feMergeNode in="shade" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
        <filter id={`sf-bm-glow-${meta.kind}`} x="-40%" y="-40%" width="180%" height="180%">
          <feGaussianBlur stdDeviation="4" result="blur" />
          <feMerge>
            <feMergeNode in="blur" />
            <feMergeNode in="SourceGraphic" />
          </feMerge>
        </filter>
      </defs>

      {/* Isometric display plinth: gives every model a real 3D ground plane. */}
      <g aria-hidden="true">
        <polygon points="160,150 304,190 160,226 16,190" fill={`url(#sf-bm-floor-${meta.kind})`} stroke={`url(#sf-bm-edge-${meta.kind})`} strokeWidth="1.1" />
        <polygon points="160,150 304,190 160,226 16,190" fill={`url(#sf-bm-grid-${meta.kind})`} opacity={live ? 0.9 : 0.45} />
        <polyline points="16,190 16,198 160,234 304,198 304,190" fill="none" stroke={bodyEdge} strokeWidth="2" opacity="0.7" />
        <ellipse cx="160" cy="198" rx={live ? 104 : 84} ry="16" fill={c} opacity={live ? 0.16 : 0.06} filter={`url(#sf-bm-glow-${meta.kind})`} />
      </g>

      {/* Extruded, subtly tilted device body rendered through the depth filter. */}
      <g transform="translate(160 108) scale(1.03 0.92) translate(-160 -100)" filter={`url(#sf-bm-depth-${meta.kind})`}>
        {children}
        {/* Top-left sheen sells the extruded chassis surface. */}
        <polygon points="24,42 296,42 296,60 60,60" fill={`url(#sf-bm-sheen-${meta.kind})`} opacity="0.5" pointerEvents="none" />
      </g>
      {extra}

      {/* Real identity overlay header. */}
      <g>
        <rect x="8" y="6" width={W - 16} height={identityLine ? 27 : 18} rx="5" fill="#040812" opacity="0.82" stroke={bodyEdge} strokeWidth="0.7" />
        <circle cx="18" cy={identityLine ? 14 : 15} r="2.6" fill={live ? c : boot ? '#f59e0b' : '#334155'} />
        <text x="26" y={identityLine ? 16 : 18} fill="#e2e8f0" fontSize="8.6" fontFamily="ui-monospace, monospace" letterSpacing="0.8">
          {label.slice(0, 34).toUpperCase()}
        </text>
        {identityLine && (
          <text x="26" y="27" fill="#94a3b8" fontSize="7.4" fontFamily="ui-monospace, monospace">
            {identityLine.slice(0, 54)}
          </text>
        )}
      </g>

      {live && !reduced && (
        <rect x="0" y="0" width={W} height="2" fill={c} opacity="0.55" className="sf-bench-scanline" />
      )}
      <g transform={`translate(${W - 46} ${H - 20})`}>
        <rect x="0" y="0" width="8" height="8" rx="2" fill={live ? c : '#1f2937'} opacity={live ? 0.95 : 0.6} />
        <rect x="12" y="0" width="8" height="8" rx="2" fill={boot ? '#f59e0b' : live ? '#34d399' : '#1f2937'} opacity={live || boot ? 0.9 : 0.6} />
        <rect x="24" y="0" width="8" height="8" rx="2" fill={boot ? c : '#1f2937'} className={boot && !reduced ? 'sf-bench-led-blink' : undefined} />
      </g>
      <text x="12" y={H - 10} fill="#64748b" fontSize="9" fontFamily="ui-monospace, monospace" letterSpacing="1.5">
        {transportLabel}
      </text>
      <text x={W - 12} y={H - 18} textAnchor="end" fill={live ? c : '#475569'} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
        {statusLabel}
      </text>
    </svg>
  );

  switch (meta.model) {
    case 'mouse':
      return shell(
        <g>
          {/* mouse body */}
          <path d="M160 26 C118 26 92 54 92 96 L92 122 C92 152 122 170 160 170 C198 170 228 152 228 122 L228 96 C228 54 202 26 160 26 Z" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <line x1="160" y1="26" x2="160" y2="84" stroke={bodyEdge} strokeWidth="1.4" />
          {/* buttons */}
          <path d="M92 96 C92 62 122 40 156 40 L156 92 Z" fill="#0f1930" stroke={bodyEdge} strokeWidth="1" />
          <path d="M228 96 C228 62 198 40 164 40 L164 92 Z" fill="#0f1930" stroke={bodyEdge} strokeWidth="1" />
          {/* scroll wheel */}
          <rect x="153" y="52" width="14" height="26" rx="7" fill={bodyEdge} stroke={c} strokeWidth={live ? 1.2 : 0.8} />
          <circle cx="160" cy="65" r="3" fill={led} />
          {/* side buttons */}
          <rect x="86" y="98" width="7" height="22" rx="3" fill={bodyEdge} />
          <rect x="227" y="98" width="7" height="22" rx="3" fill={bodyEdge} />
          {/* sensor lens */}
          <ellipse cx="160" cy="136" rx="17" ry="17" fill={`url(#sf-bm-lens-${meta.kind})`} stroke={c} strokeWidth={live ? 1.4 : 0.8} />
          <circle cx="160" cy="136" r={live ? 4.5 : 2.5} fill={c} opacity={live ? 0.9 : 0.5} />
          {/* cable */}
          <path d="M160 170 L160 186 Q160 196 150 196 L96 196" fill="none" stroke={bodyEdge} strokeWidth="2" />
          <text x="96" y="186" fill="#64748b" fontSize="9" fontFamily="ui-monospace, monospace">USB-A</text>
        </g>,
      );
    case 'keyboard':
      return shell(
        <g>
          <rect x="20" y="40" width="280" height="118" rx="10" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          {[0, 1, 2, 3].map((r) =>
            Array.from({ length: 14 }, (_, i) => (
              <rect key={`${r}-${i}`} x={30 + i * 19} y={50 + r * 24} width="15" height="18" rx="3" fill="#101c33" stroke={bodyEdge} strokeWidth="0.8" />
            )),
          )}
          <rect x="248" y="122" width="44" height="18" rx="3" fill={bodyEdge} stroke={c} strokeWidth={live ? 1 : 0.6} />
          <rect x="30" y="122" width="62" height="18" rx="3" fill={bodyEdge} />
          <circle cx="266" cy="52" r="3.2" fill={led} />
          <path d="M300 158 L300 178" stroke={bodyEdge} strokeWidth="2" />
        </g>,
      );
    case 'gamepad':
      return shell(
        <g>
          <path d="M110 40 L210 40 C258 40 288 74 288 116 C288 152 262 162 244 150 L222 132 L98 132 L76 150 C58 162 32 152 32 116 C32 74 62 40 110 40 Z" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <circle cx="88" cy="82" r="17" fill={bodyEdge} stroke={c} strokeWidth="0.9" />
          <circle cx="88" cy="65" r="6" fill="#101c33" stroke={bodyEdge} />
          <circle cx="71" cy="82" r="6" fill="#101c33" stroke={bodyEdge} />
          <circle cx="105" cy="82" r="6" fill="#101c33" stroke={bodyEdge} />
          <circle cx="88" cy="99" r="6" fill="#101c33" stroke={bodyEdge} />
          <circle cx="232" cy="82" r="17" fill={bodyEdge} stroke={c} strokeWidth="0.9" />
          <circle cx="215" cy="82" r="4.5" fill="#c084fc" opacity={live ? 0.9 : 0.4} />
          <circle cx="249" cy="82" r="4.5" fill="#38bdf8" opacity={live ? 0.9 : 0.4} />
          <circle cx="232" cy="65" r="4.5" fill="#34d399" opacity={live ? 0.9 : 0.4} />
          <circle cx="232" cy="99" r="4.5" fill="#fbbf24" opacity={live ? 0.9 : 0.4} />
          <rect x="138" y="88" width="44" height="12" rx="6" fill={bodyEdge} />
          <circle cx="160" cy="70" r="2.6" fill={led} />
        </g>,
      );
    case 'camera':
      return shell(
        <g>
          <rect x="56" y="42" width="208" height="116" rx="14" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <circle cx="160" cy="100" r="42" fill={`url(#sf-bm-lens-${meta.kind})`} stroke={bodyEdge} strokeWidth="2" />
          <circle cx="160" cy="100" r="30" fill="none" stroke={c} strokeWidth={live ? 1.6 : 0.9} opacity={live ? 0.9 : 0.5} />
          <circle cx="160" cy="100" r="18" fill="none" stroke={c} strokeWidth="1" opacity="0.5" />
          <circle cx="160" cy="100" r="6" fill="#020409" stroke={bodyEdge} />
          <circle cx="150" cy="90" r="4" fill={c} opacity={live ? 0.5 : 0.2} />
          <rect x="72" y="52" width="30" height="10" rx="3" fill={bodyEdge} />
          <circle cx="236" cy="58" r="4" fill={led} />
          <rect x="120" y="34" width="80" height="10" rx="3" fill="#101c33" stroke={bodyEdge} />
          {/* IR LEDs */}
          {[0, 1, 2, 3, 4].map((i) => (
            <circle key={i} cx={132 + i * 14} cy={130} r="2.6" fill="#7f1d1d" opacity={live ? 0.75 : 0.3} />
          ))}
          {/* mount */}
          <rect x="150" y="158" width="20" height="18" rx="3" fill={bodyEdge} />
          <rect x="128" y="172" width="64" height="8" rx="4" fill="#101c33" stroke={bodyEdge} />
        </g>,
      );
    case 'gateway':
      return shell(
        <g>
          <rect x="72" y="86" width="176" height="76" rx="10" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          {/* antennas */}
          <path d="M104 86 L96 44" stroke={bodyEdge} strokeWidth="3" />
          <circle cx="96" cy="40" r="4" fill={led} />
          <path d="M216 86 L224 44" stroke={bodyEdge} strokeWidth="3" />
          <circle cx="224" cy="40" r="4" fill={led} />
          {/* signal arcs */}
          {live && !reduced &&
            [1, 2].map((i) => (
              <path key={i} d={`M${160} 100 q ${i * 12} ${-i * 6} 0 ${-i * 12}`} fill="none" stroke={c} strokeWidth="1" opacity={0.65 - i * 0.2} />
            ))}
          <rect x="88" y="102" width="60" height="8" rx="2" fill={bodyEdge} />
          <rect x="88" y="118" width="88" height="6" rx="2" fill="#101c33" />
          <circle cx="212" cy="106" r="3.4" fill={live ? '#34d399' : '#1f2937'} />
          <circle cx="222" cy="106" r="3.4" fill={live ? c : '#1f2937'} />
          <circle cx="232" cy="106" r="3.4" fill={boot ? '#f59e0b' : '#1f2937'} className={boot && !reduced ? 'sf-bench-led-blink' : undefined} />
          {/* eth ports */}
          <rect x="120" y="140" width="18" height="18" rx="2" fill="#020409" stroke={bodyEdge} />
          <rect x="142" y="140" width="18" height="18" rx="2" fill="#020409" stroke={bodyEdge} />
          <rect x="164" y="140" width="18" height="18" rx="2" fill="#020409" stroke={bodyEdge} />
        </g>,
      );
    case 'storage':
      return shell(
        <g>
          <rect x="70" y="80" width="150" height="82" rx="12" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <rect x="220" y="96" width="52" height="48" rx="4" fill="#101c33" stroke={bodyEdge} />
          <rect x="228" y="104" width="36" height="6" rx="2" fill={bodyEdge} />
          <rect x="228" y="116" width="36" height="6" rx="2" fill={bodyEdge} />
          <rect x="228" y="128" width="24" height="6" rx="2" fill={live ? c : bodyEdge} opacity={live ? 0.9 : 0.6} />
          <circle cx="86" cy="94" r="3" fill={led} />
          <text x="82" y="128" fill="#64748b" fontSize="10" fontFamily="ui-monospace, monospace">SSD</text>
          <path d="M70 122 L220 122" stroke={bodyEdge} strokeWidth="1" />
          <rect x="88" y="134" width="52" height="16" rx="3" fill="#020409" stroke={bodyEdge} />
        </g>,
      );
    case 'audio':
      return shell(
        <g>
          <rect x="60" y="70" width="200" height="92" rx="14" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <circle cx="120" cy="116" r="26" fill="#020409" stroke={bodyEdge} strokeWidth="2" />
          <circle cx="120" cy="116" r="18" fill={bodyEdge} />
          <circle cx="120" cy="116" r="7" fill={live ? c : '#1f2937'} opacity={live ? 0.8 : 0.5} />
          <circle cx="200" cy="104" r="12" fill="#020409" stroke={bodyEdge} strokeWidth="1.6" />
          <circle cx="200" cy="104" r="5" fill={bodyEdge} />
          <rect x="150" y="88" width="10" height="40" rx="5" fill={bodyEdge} />
          <rect x="166" y="88" width="10" height="40" rx="5" fill={bodyEdge} />
          <circle cx="228" cy="86" r="3" fill={led} />
          {/* volume bars */}
          {[0, 1, 2, 3].map((i) => (
            <rect key={i} x={150 + i * 14} y={140 - (live ? (i % 3) * 5 + 5 : 4)} width="8" height={live ? (i % 3) * 5 + 5 : 4} rx="2" fill={c} opacity={live ? 0.8 : 0.4} />
          ))}
        </g>,
      );
    case 'serial':
      return shell(
        <g>
          <rect x="84" y="60" width="152" height="104" rx="10" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          {/* bridge chip */}
          <rect x="116" y="88" width="60" height="34" rx="4" fill="#101c33" stroke={c} strokeWidth={live ? 1.2 : 0.7} />
          <circle cx="126" cy="98" r="1.8" fill={led} />
          <circle cx="166" cy="98" r="1.8" fill={led} />
          <circle cx="126" cy="112" r="1.8" fill={led} />
          <circle cx="166" cy="112" r="1.8" fill={led} />
          <text x="120" y="76" fill="#64748b" fontSize="9" fontFamily="ui-monospace, monospace">UART BRIDGE</text>
          {/* DB9 / pin header */}
          <rect x="196" y="96" width="34" height="26" rx="3" fill="#020409" stroke={bodyEdge} />
          {[0, 1, 2, 3, 4].map((i) => (
            <circle key={i} cx={203 + i * 6} cy="103" r="1.6" fill={bodyEdge} />
          ))}
          {[0, 1, 2, 3, 4].map((i) => (
            <circle key={`b${i}`} cx={203 + i * 6} cy="115" r="1.6" fill={bodyEdge} />
          ))}
          {/* RX/TX LEDs */}
          <circle cx="98" cy="150" r="3.4" fill={live ? '#34d399' : '#1f2937'} />
          <circle cx="112" cy="150" r="3.4" fill={live ? '#f59e0b' : '#1f2937'} />
          <text x="122" y="153" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace">RX / TX</text>
        </g>,
      );
    case 'hub':
      return shell(
        <g>
          <rect x="52" y="72" width="216" height="88" rx="10" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          {[0, 1, 2, 3].map((i) => (
            <g key={i}>
              <rect x={68 + i * 48} y="92" width="34" height="30" rx="3" fill="#020409" stroke={bodyEdge} />
              <rect x={74 + i * 48} y="100" width="22" height="14" rx="2" fill="#0b1424" stroke={bodyEdge} strokeWidth="0.7" />
              <rect x={78 + i * 48} y="126" width="6" height="10" rx="2" fill={live && i === 1 ? '#34d399' : '#1f2937'} />
            </g>
          ))}
          <text x="68" y="88" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace" letterSpacing="1">4× USB-A DOWNSTREAM</text>
          <rect x="244" y="88" width="18" height="46" rx="3" fill="#101c33" stroke={bodyEdge} />
        </g>,
      );
    case 'wifi-card':
      return shell(
        <g>
          <rect x="120" y="60" width="80" height="120" rx="8" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          {/* PCB */}
          <rect x="132" y="72" width="56" height="70" rx="4" fill="#04121f" stroke={c} strokeWidth={live ? 1.1 : 0.7} />
          {/* antenna connectors */}
          <circle cx="146" cy="152" r="5" fill="#020409" stroke={bodyEdge} strokeWidth="1.4" />
          <circle cx="174" cy="152" r="5" fill="#020409" stroke={bodyEdge} strokeWidth="1.4" />
          {/* radio waves */}
          {live && !reduced &&
            [1, 2, 3].map((i) => (
              <path key={i} d={`M200 ${86} q ${i * 14} ${-i * 5} 0 ${-i * 18}`} fill="none" stroke={c} strokeWidth="1.1" opacity={0.7 - i * 0.18} />
            ))}
          <rect x="144" y="84" width="32" height="12" rx="2" fill={bodyEdge} />
          <circle cx="160" cy="112" r="10" fill="#020409" stroke={bodyEdge} />
          <circle cx="160" cy="112" r="4" fill={led} />
        </g>,
      );
    case 'ble-dongle':
      return shell(
        <g>
          <rect x="116" y="70" width="88" height="110" rx="12" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <rect x="134" y="88" width="52" height="52" rx="6" fill="#04121f" stroke={c} strokeWidth={live ? 1.2 : 0.7} />
          {/* bluetooth rune */}
          <path d="M150 96 L162 108 L150 120 M162 96 L150 108 L162 120" fill="none" stroke={c} strokeWidth="1.6" opacity={live ? 0.95 : 0.5} />
          <path d="M150 96 L150 120" stroke={c} strokeWidth="1.6" opacity={live ? 0.95 : 0.5} />
          <circle cx="204" cy="92" r="3" fill={led} />
          <text x="134" y="158" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace" letterSpacing="1">BLE 5.2</text>
          {live && !reduced &&
            [1, 2].map((i) => (
              <circle key={i} cx="160" cy="114" r={i * 16} fill="none" stroke={c} strokeWidth="0.9" opacity={0.5 - i * 0.16} />
            ))}
        </g>,
      );
    case 'phone':
    case 'generic':
    default:
      return shell(
        <g>
          <rect x="118" y="34" width="84" height="140" rx="12" fill={`url(#sf-bm-body-${meta.kind})`} stroke={bodyEdge} strokeWidth="1.6" />
          <rect x="126" y="46" width="68" height="112" rx="4" fill="#020409" />
          {live && (
            <>
              <rect x="132" y="56" width="56" height="8" rx="2" fill={c} opacity="0.4" />
              <circle cx="160" cy="102" r="18" fill="none" stroke={c} strokeWidth="1.4" opacity="0.7" />
              <circle cx="160" cy="102" r="8" fill={c} opacity="0.5" />
              <rect x="134" y="132" width="18" height="12" rx="3" fill={bodyEdge} />
              <rect x="156" y="132" width="18" height="12" rx="3" fill={bodyEdge} />
              <rect x="178" y="132" width="18" height="12" rx="3" fill={bodyEdge} />
            </>
          )}
          <rect x="140" y="30" width="40" height="5" rx="2.5" fill={bodyEdge} />
        </g>,
      );
  }
}

export const DeviceBenchModel = memo(DeviceBenchModelInner);
export default DeviceBenchModel;
