'use client';
import { useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion, useMotionValue, useSpring, useTransform } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { glassGlow } from './ui';
import { sfxSelect } from '../audio/sfx';

type Hotspot = {
  id: string;
  x: number; // %
  y: number; // %
  label: string;
  metric: string;
  detail: string;
};

type HardwareModel = {
  id: string;
  tab: string;
  src: string;
  eyebrow: string;
  title: string;
  subtitle: string;
  specs: readonly [string, string][];
  hotspots: Hotspot[];
};

const HARDWARE_MODELS: HardwareModel[] = [
  {
    id: 'gateway-pcb',
    tab: '01 · Gateway PCB',
    src: '/devices/reel-1.jpg',
    eyebrow: '3D TWIN · EMBEDDED GATEWAY',
    title: 'Industrial Hub Cutaway & JTAG Bus',
    subtitle: 'Drag to orbit or play the 3D optical scan loop across PCB traces, UART probes, and SoC gates.',
    specs: [
      ['ARCHITECTURE', 'ARMv8-A Cortex + SPI NOR'],
      ['DEBUG PROBES', 'SWD / JTAG / UART0'],
      ['ENGINE LINK', 'Symbolic + RoT + Entropy'],
    ],
    hotspots: [
      { id: 'jtag', x: 28, y: 58, label: 'JTAG / UART Probe', metric: 'RO-LOCKED', detail: 'Root-of-Trust verifies debug fuse state & unauthenticated console args.' },
      { id: 'soc', x: 53, y: 44, label: 'SoC Symbolic Core', metric: 'NX + PIE', detail: 'Symbolic constraint engine separates guarded sizeof() paths from stack overflows.' },
      { id: 'traces', x: 74, y: 63, label: 'Bus Telemetry', metric: 'LIVE', detail: 'Captures memory-mapped I/O reads and crypto PRNG seeding entropy.' },
    ],
  },
  {
    id: 'silicon-die',
    tab: '02 · Silicon Die',
    src: '/devices/reel-2.jpg',
    eyebrow: '3D TWIN · SILICON & FLASH DIE',
    title: 'Decapsulated Cortex SoC & Faraday Array',
    subtitle: 'Exploded Z-layers inspect SPI flash partitions, kernel RWX flags, and AES-GCM sealed envelopes.',
    specs: [
      ['CRYPTO VAULT', 'AES-256-GCM Sealed'],
      ['KERNEL AUDIT', 'KASLR + StackProtector'],
      ['ATTESTATION', 'SHA-256 Measured Boot'],
    ],
    hotspots: [
      { id: 'die', x: 50, y: 47, label: 'Boot ROM Root', metric: 'ATTESTED', detail: 'Cryptographic chain verified from mask ROM through U-Boot & kernel image.' },
      { id: 'flash', x: 33, y: 36, label: 'SPI NOR Flash', metric: '98.4% ENTROPY', detail: 'Gzip/SquashFS carver detects bombs, packed blobs, and shadow hashes.' },
      { id: 'shield', x: 70, y: 52, label: 'Faraday Cavity', metric: 'ISOLATED', detail: 'Org-isolated sandbox ensures multi-tenant binary bytes never mix.' },
    ],
  },
  {
    id: 'sdr-rf',
    tab: '03 · SDR RF Array',
    src: '/devices/reel-3.jpg',
    eyebrow: '3D TWIN · SDR WIRELESS RIG',
    title: 'BLE / Zigbee / Z-Wave Protocol Harness',
    subtitle: 'Kinematic camera pass over dual SMA antennas, differential protocol state fuzzing, and RF endpoints.',
    specs: [
      ['PROTOCOLS', 'BLE-GATT · MQTT · Modbus'],
      ['TLS GUARD', 'TLS 1.3 Pinning'],
      ['SSRF/WAF', 'Advanced+ Edge'],
    ],
    hotspots: [
      { id: 'sma', x: 37, y: 31, label: 'Dual SMA Frontend', metric: '2.4 GHz / Sub-GHz', detail: 'Differential protocol state fuzzer probes BLE GATT characteristic flows.' },
      { id: 'chassis', x: 56, y: 55, label: 'Coaxial Capture', metric: '4K EXECS/S', detail: 'Streaming telemetry feeds anomaly detector and N-day radar verdicts.' },
      { id: 'rf-gate', x: 76, y: 40, label: 'Endpoint Audit', metric: 'STRICT TLS', detail: 'Flags SSL_VERIFY_NONE, telnetd exposure, and open legacy ports.' },
    ],
  },
];

const CAMERA_PRESETS = [
  { id: 'iso', label: 'Iso', rx: 7, ry: -9, scale: 1.04 },
  { id: 'top', label: 'Top PCB', rx: 14, ry: 0, scale: 1.07 },
  { id: 'low', label: 'Low Orbit', rx: -8, ry: 11, scale: 1.05 },
  { id: 'reset', label: 'Center', rx: 0, ry: 0, scale: 1.02 },
] as const;

export default function Interactive3DModelStage({
  compact = false,
  defaultIndex = 0,
  heading = 'Interactive 3D Hardware Twin Model',
}: {
  compact?: boolean;
  defaultIndex?: number;
  heading?: string;
}) {
  const reduced = useSafeReducedMotion();
  const [modelIdx, setModelIdx] = useState(Math.max(0, Math.min(HARDWARE_MODELS.length - 1, defaultIndex)));
  const [playing, setPlaying] = useState(true);
  const [exploded, setExploded] = useState(true);
  const [activeSpot, setActiveSpot] = useState<string | null>(HARDWARE_MODELS[0].hotspots[0].id);
  const [zoom, setZoom] = useState(1.03);
  const stageRef = useRef<HTMLElement>(null);
  const dragging = useRef<{ x: number; y: number; rx: number; ry: number } | null>(null);

  // Initialize at 0 on SSR so first client paint matches identically before orbit ticks.
  const rawRx = useMotionValue(0);
  const rawRy = useMotionValue(0);
  const rx = useSpring(rawRx, { stiffness: 120, damping: 18, mass: 0.6 });
  const ry = useSpring(rawRy, { stiffness: 120, damping: 18, mass: 0.6 });
  const parallaxX = useTransform(ry, [-18, 18], [-16, 16]);
  const parallaxY = useTransform(rx, [-18, 18], [14, -14]);

  const model = HARDWARE_MODELS[modelIdx];
  const selectedSpot = model.hotspots.find((h) => h.id === activeSpot) ?? model.hotspots[0];

  // Pause kinematic orbit RAF completely when scrolled off-screen or tab is hidden.
  useEffect(() => {
    if (reduced || !playing) return;
    const el = stageRef.current;
    let inView = true;
    let raf = 0;
    let alive = true;
    const t0 = performance.now();

    const tick = (now: number) => {
      raf = 0;
      if (!alive || !inView || document.visibilityState !== 'visible') return;
      if (!dragging.current) {
        const t = (now - t0) / 1000;
        rawRy.set(Math.sin(t * 0.55) * 9.5);
        rawRx.set(Math.cos(t * 0.42) * 5.5 + 3);
      }
      raf = requestAnimationFrame(tick);
    };
    const startLoop = () => {
      if (alive && inView && document.visibilityState === 'visible' && !raf) {
        raf = requestAnimationFrame(tick);
      }
    };

    const io =
      el && typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((e) => e.isIntersecting);
              if (inView) startLoop();
              else {
                cancelAnimationFrame(raf);
                raf = 0;
              }
            },
            { rootMargin: '120px' },
          )
        : null;
    if (io && el) io.observe(el);
    document.addEventListener('visibilitychange', startLoop);
    startLoop();
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io?.disconnect();
      document.removeEventListener('visibilitychange', startLoop);
    };
  }, [playing, reduced, rawRx, rawRy]);

  const selectModel = (i: number) => {
    setModelIdx(i);
    setActiveSpot(HARDWARE_MODELS[i].hotspots[0].id);
    sfxSelect();
  };

  const applyPreset = (p: (typeof CAMERA_PRESETS)[number]) => {
    setPlaying(false);
    rawRx.set(p.rx);
    rawRy.set(p.ry);
    setZoom(p.scale);
    sfxSelect();
  };

  return (
    <section
      ref={stageRef}
      className="sf-glass sf-3d-shell"
      onPointerMove={(e) => {
        glassGlow(e);
        if (dragging.current) {
          const dx = e.clientX - dragging.current.x;
          const dy = e.clientY - dragging.current.y;
          rawRy.set(Math.max(-20, Math.min(20, dragging.current.ry + dx * 0.14)));
          rawRx.set(Math.max(-18, Math.min(18, dragging.current.rx - dy * 0.14)));
        } else if (!playing && !reduced) {
          const rect = e.currentTarget.getBoundingClientRect();
          const nx = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
          const ny = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
          rawRy.set(nx * 10);
          rawRx.set(-ny * 7);
        }
      }}
      onPointerUp={() => {
        dragging.current = null;
      }}
      onPointerLeave={() => {
        dragging.current = null;
      }}
    >
      <div className="sf-3d-toolbar">
        <div>
          <div style={{ fontSize: 10.5, letterSpacing: 2.2, color: '#22d3ee', fontFamily: 'monospace' }}>
            {model.eyebrow}
          </div>
          <h3 style={{ margin: '2px 0 0', fontSize: compact ? 16 : 19, color: '#f8fafc' }}>{heading}</h3>
        </div>
        <div className="sf-3d-tabs" role="tablist" aria-label="Hardware 3D models">
          {HARDWARE_MODELS.map((m, i) => (
            <button
              key={m.id}
              type="button"
              role="tab"
              aria-selected={i === modelIdx}
              className={`sf-btn${i === modelIdx ? ' sf-btn-accent' : ''}`}
              style={{ padding: '6px 11px', fontSize: 11.5 }}
              onClick={() => selectModel(i)}
            >
              {m.tab}
            </button>
          ))}
        </div>
      </div>

      <div
        className="sf-3d-viewport"
        style={{ height: compact ? 310 : 420, cursor: 'grab' }}
        onPointerDown={(e) => {
          setPlaying(false);
          dragging.current = { x: e.clientX, y: e.clientY, rx: rawRx.get(), ry: rawRy.get() };
        }}
      >
        <motion.div
          className="sf-3d-card"
          style={
            reduced
              ? undefined
              : {
                  rotateX: rx,
                  rotateY: ry,
                  scale: zoom,
                  transformPerspective: 1350,
                  transformStyle: 'preserve-3d',
                }
          }
        >
          <AnimatePresence mode="wait">
            <motion.div
              key={model.id}
              initial={reduced ? false : { opacity: 0, scale: 1.06 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={reduced ? undefined : { opacity: 0, scale: 0.97 }}
              transition={{ duration: 0.45, ease: [0.22, 1, 0.36, 1] }}
              className="sf-3d-plate-layer"
            >
              <motion.img
                src={model.src}
                alt={model.title}
                draggable={false}
                decoding="async"
                loading={modelIdx === 0 ? 'eager' : 'lazy'}
                className={`sf-3d-img${playing && !reduced ? ' sf-3d-kenburns' : ''}`}
                style={reduced ? undefined : { x: parallaxX, y: parallaxY }}
              />
              <div className="sf-3d-vignette" aria-hidden />
            </motion.div>
          </AnimatePresence>

          {/* Exploded Layer 2: Holographic Mesh Grid */}
          <div
            className="sf-3d-holo-grid"
            style={{ transform: `translateZ(${exploded ? 22 : 4}px)` }}
            aria-hidden
          />

          {/* Exploded Layer 3: Animated Optical Scan Beam */}
          {playing && !reduced && (
            <div
              className="sf-3d-scan-beam"
              style={{ transform: `translateZ(${exploded ? 34 : 8}px)` }}
              aria-hidden
            />
          )}

          {/* Exploded Layer 4: Interactive Telemetry Hotspots */}
          <div
            className="sf-3d-hotspots"
            style={{ transform: `translateZ(${exploded ? 50 : 12}px)` }}
          >
            {model.hotspots.map((spot) => {
              const active = spot.id === selectedSpot.id;
              return (
                <button
                  key={spot.id}
                  type="button"
                  className={`sf-3d-pin${active ? ' active' : ''}`}
                  style={{ left: `${spot.x}%`, top: `${spot.y}%` }}
                  onClick={(e) => {
                    e.stopPropagation();
                    setActiveSpot(spot.id);
                    sfxSelect();
                  }}
                >
                  <span className="sf-3d-pin-dot" />
                  <span className="sf-3d-pin-tag">{spot.label}</span>
                </button>
              );
            })}
          </div>
        </motion.div>

        {/* Bottom-left active hotspot readout */}
        <div className="sf-3d-hud-card">
          <div style={{ display: 'flex', justifyContent: 'space-between', gap: 10, alignItems: 'center' }}>
            <b style={{ color: '#f8fafc', fontSize: 12.5 }}>{selectedSpot.label}</b>
            <span style={{ fontSize: 10, fontFamily: 'monospace', color: '#6ee7b7', background: 'rgba(16,185,129,0.16)', border: '1px solid rgba(52,211,153,0.4)', borderRadius: 999, padding: '2px 8px' }}>
              {selectedSpot.metric}
            </span>
          </div>
          <p style={{ margin: '4px 0 0', fontSize: 11.5, color: '#cbd5e1', lineHeight: 1.45 }}>
            {selectedSpot.detail}
          </p>
        </div>
      </div>

      {/* Camera Orbit Presets + Playback + Specs Strip */}
      <div className="sf-3d-footer">
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className={`sf-btn${playing ? ' sf-btn-accent' : ''}`}
            style={{ padding: '5px 10px', fontSize: 11.5 }}
            onClick={() => {
              setPlaying((p) => !p);
              sfxSelect();
            }}
          >
            {playing ? '❚❚ Video Orbit' : '▶ Video Orbit'}
          </button>
          <button
            type="button"
            className={`sf-btn${exploded ? ' sf-btn-accent' : ''}`}
            style={{ padding: '5px 10px', fontSize: 11.5 }}
            onClick={() => {
              setExploded((v) => !v);
              sfxSelect();
            }}
          >
            {exploded ? '◈ 3D Depth: On' : '◇ 3D Depth: Flat'}
          </button>
          {CAMERA_PRESETS.map((p) => (
            <button
              key={p.id}
              type="button"
              className="sf-btn"
              style={{ padding: '5px 9px', fontSize: 11 }}
              onClick={() => applyPreset(p)}
            >
              {p.label}
            </button>
          ))}
        </div>
        <div className="sf-3d-specs">
          {model.specs.map(([k, v]) => (
            <span key={k}>
              <small style={{ color: '#64748b' }}>{k}: </small>
              <b style={{ color: '#a5f3fc' }}>{v}</b>
            </span>
          ))}
        </div>
      </div>
    </section>
  );
}
