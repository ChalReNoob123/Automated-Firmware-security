'use client';
import { memo, useCallback, useEffect, useRef, useState } from 'react';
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
    eyebrow: '3D VIDEO TWIN · EMBEDDED GATEWAY',
    title: 'Industrial Hub Cutaway & JTAG Bus',
    subtitle: 'Drag to orbit or scrub the 3D optical scan video loop across PCB traces, UART probes, and SoC gates.',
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
    eyebrow: '3D VIDEO TWIN · SILICON & FLASH DIE',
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
    eyebrow: '3D VIDEO TWIN · SDR WIRELESS RIG',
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
  {
    id: 'ecu-glitch',
    tab: '04 · ECU Glitch Rig',
    src: '/devices/reel-4.jpg',
    eyebrow: '3D VIDEO TWIN · AUTOMOTIVE CAN-BUS ECU',
    title: 'Voltage Fault-Injection & BGA Probe Rig',
    subtitle: 'Precision laser optical timing and crowbar glitch probe sweep across protected bootloader stages.',
    specs: [
      ['BUS', 'CAN-FD · FlexRay · LIN'],
      ['GLITCH WINDOW', '4.2ns Crowbar Sweep'],
      ['PROTECTION', 'Lockstep BootGuard'],
    ],
    hotspots: [
      { id: 'bga-pin', x: 48, y: 46, label: 'BGA Optical Array', metric: 'LASER LOCKED', detail: 'Sub-millimeter cyan alignment beam probes secure-boot signature branch timing.' },
      { id: 'can-rail', x: 26, y: 60, label: 'CAN-FD Transceiver', metric: 'FRAME FUZZ', detail: 'Monitors malformed UDS diagnostic frames and bootloader unlock seeds.' },
      { id: 'vcore', x: 71, y: 52, label: 'VCORE Shunt Probe', metric: '1.12V PULSE', detail: 'Detects brownout reset bypass attempts and clock-glitch anomalies.' },
    ],
  },
  {
    id: 'tpm-enclave',
    tab: '05 · Edge TPM Enclave',
    src: '/devices/reel-5.jpg',
    eyebrow: '3D VIDEO TWIN · EDGE COMPUTE ENCLAVE',
    title: 'Autonomous SoC & Sapphire TPM 2.0 Vault',
    subtitle: 'Volumetric scan of hardware Root-of-Trust registers, sealed NV indices, and encrypted trace veins.',
    specs: [
      ['ENCLAVE', 'TPM 2.0 · OP-TEE'],
      ['KEY STORAGE', 'Hardware Sealed EK'],
      ['MEMORY', 'PXN + MTE Guarded'],
    ],
    hotspots: [
      { id: 'tpm-die', x: 52, y: 48, label: 'TPM 2.0 Core', metric: 'PCR-SIGNED', detail: 'Audits PCR[0..7] quote integrity and weak RSA-1024 endorsement keys.' },
      { id: 'sapphire', x: 35, y: 38, label: 'Mesh Anti-Tamper', metric: 'ACTIVE GRID', detail: 'Detects microprobing discontinuity and cold-boot SRAM retention decay.' },
      { id: 'bus-enc', x: 72, y: 58, label: 'Memory Encryption', metric: 'XTS-AES-256', detail: 'Validates DRAM inline crypto engine keys against side-channel leakage.' },
    ],
  },
  {
    id: 'fido-uefi',
    tab: '06 · FIDO2 + UEFI Bench',
    src: '/devices/reel-6.jpg',
    eyebrow: '3D VIDEO TWIN · ZERO-TRUST AUTH BENCH',
    title: 'FIDO2 Hardware Token & SPI UEFI Cradle',
    subtitle: 'Combined hardware credential attestation and SPI flash verification prior to workspace enrollment.',
    specs: [
      ['AUTH', 'FIDO2 · TOTP · OAuth2'],
      ['FIRMWARE', 'UEFI + Capsule Sign'],
      ['LEDGER', 'SHA-256 Chain'],
    ],
    hotspots: [
      { id: 'fido-key', x: 39, y: 54, label: 'FIDO2 Cryptokey', metric: 'P-256 ECDSA', detail: 'Hardware-backed asymmetric attestation prevents credential replay across origins.' },
      { id: 'spi-dock', x: 64, y: 44, label: 'UEFI SPI Cradle', metric: 'VERIFIED ROM', detail: 'Cross-checks DXE driver hashes and flags unsigned OptionROM patches.' },
      { id: 'fiber-link', x: 78, y: 64, label: 'Optic Telemetry', metric: 'ZERO-TRUST', detail: 'Streams cryptographic boot measurements directly into SentinelForge SIEM.' },
    ],
  },
];

const CAMERA_PRESETS = [
  { id: 'iso', label: 'Iso', rx: 7, ry: -9, scale: 1.04 },
  { id: 'top', label: 'Top PCB', rx: 14, ry: 0, scale: 1.07 },
  { id: 'low', label: 'Low Orbit', rx: -8, ry: 11, scale: 1.05 },
  { id: 'reset', label: 'Center', rx: 0, ry: 0, scale: 1.02 },
] as const;

const CYCLE_DURATION_SEC = 16;

function formatClock(sec: number) {
  const s = Math.max(0, Math.floor(sec));
  return `00:${String(s).padStart(2, '0')}`;
}

function Interactive3DModelStageInner({
  compact = false,
  defaultIndex = 0,
  heading = 'Interactive 3D Hardware Twin Video Model',
}: {
  compact?: boolean;
  defaultIndex?: number;
  heading?: string;
}) {
  const reduced = useSafeReducedMotion();
  const safeDefault = Math.max(0, Math.min(HARDWARE_MODELS.length - 1, defaultIndex));
  const [modelIdx, setModelIdx] = useState(safeDefault);
  const [playing, setPlaying] = useState(true);
  const [autoCycle, setAutoCycle] = useState(false);
  const [speed, setSpeed] = useState<0.5 | 1 | 2>(1);
  const [exploded, setExploded] = useState(true);
  const [activeSpot, setActiveSpot] = useState<string | null>(HARDWARE_MODELS[safeDefault].hotspots[0].id);
  const [zoom, setZoom] = useState(1.03);
  const [progress, setProgress] = useState(0); // 0..1 visual video phase
  const stageRef = useRef<HTMLElement>(null);
  const dragging = useRef<{ x: number; y: number; rx: number; ry: number } | null>(null);
  const phaseRef = useRef(0);

  // Initialize at 0 on SSR so first client paint matches identically before orbit ticks.
  const rawRx = useMotionValue(0);
  const rawRy = useMotionValue(0);
  const rx = useSpring(rawRx, { stiffness: 120, damping: 18, mass: 0.6 });
  const ry = useSpring(rawRy, { stiffness: 120, damping: 18, mass: 0.6 });
  const parallaxX = useTransform(ry, [-20, 20], [-18, 18]);
  const parallaxY = useTransform(rx, [-20, 20], [16, -16]);

  const model = HARDWARE_MODELS[modelIdx];
  const selectedSpot = model.hotspots.find((h) => h.id === activeSpot) ?? model.hotspots[0];

  // Pause kinematic orbit RAF completely when scrolled off-screen or tab is hidden.
  useEffect(() => {
    if (reduced || !playing) return;
    const el = stageRef.current;
    let inView = true;
    let raf = 0;
    let alive = true;
    let lastNow = performance.now();
    let uiTickAccum = 0;

    const tick = (now: number) => {
      raf = 0;
      if (!alive || !inView || document.visibilityState !== 'visible') return;
      const dt = Math.min(0.1, Math.max(0, (now - lastNow) / 1000));
      lastNow = now;
      if (!dragging.current) {
        phaseRef.current = (phaseRef.current + (dt * speed) / CYCLE_DURATION_SEC) % 1;
        const rad = phaseRef.current * Math.PI * 2;
        rawRy.set(Math.sin(rad) * 10.5);
        rawRx.set(Math.cos(rad * 0.8) * 6 + 3);
        uiTickAccum += dt;
        // Throttle scrubber React state updates to ~10Hz so DOM never janks
        if (uiTickAccum >= 0.1) {
          uiTickAccum = 0;
          setProgress(phaseRef.current);
        }
      }
      raf = requestAnimationFrame(tick);
    };
    const startLoop = () => {
      lastNow = performance.now();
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
  }, [playing, reduced, speed, rawRx, rawRy]);

  // Optional continuous hardware tour video cycle across all 6 hardware twins
  useEffect(() => {
    if (!autoCycle || !playing || reduced) return;
    const iv = window.setInterval(() => {
      setModelIdx((curr) => {
        const next = (curr + 1) % HARDWARE_MODELS.length;
        setActiveSpot(HARDWARE_MODELS[next].hotspots[0].id);
        return next;
      });
    }, 6500);
    return () => window.clearInterval(iv);
  }, [autoCycle, playing, reduced]);

  const selectModel = useCallback((i: number) => {
    setModelIdx(i);
    setActiveSpot(HARDWARE_MODELS[i].hotspots[0].id);
    sfxSelect();
  }, []);

  const applyPreset = useCallback(
    (p: (typeof CAMERA_PRESETS)[number]) => {
      setPlaying(false);
      rawRx.set(p.rx);
      rawRy.set(p.ry);
      setZoom(p.scale);
      sfxSelect();
    },
    [rawRx, rawRy],
  );

  const scrubTo = useCallback(
    (nextPhase: number) => {
      const clamped = Math.max(0, Math.min(1, nextPhase));
      phaseRef.current = clamped;
      setProgress(clamped);
      const rad = clamped * Math.PI * 2;
      rawRy.set(Math.sin(rad) * 10.5);
      rawRx.set(Math.cos(rad * 0.8) * 6 + 3);
    },
    [rawRx, rawRy],
  );

  const cycleSpeed = useCallback(() => {
    sfxSelect();
    setSpeed((prev) => (prev === 1 ? 2 : prev === 2 ? 0.5 : 1));
  }, []);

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
          <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
            <span className="sf-3d-live-rec">
              <i className={playing && !reduced ? 'on' : ''} />
              {playing && !reduced ? '3D STREAM' : 'PAUSED'}
            </span>
            <span style={{ fontSize: 10.5, letterSpacing: 2, color: '#22d3ee', fontFamily: 'monospace' }}>
              {model.eyebrow}
            </span>
          </div>
          <h3 style={{ margin: '4px 0 0', fontSize: compact ? 16 : 19, color: '#f8fafc' }}>{heading}</h3>
        </div>
        <div className="sf-3d-tabs" role="tablist" aria-label="Hardware 3D video models">
          {HARDWARE_MODELS.map((m, i) => (
            <button
              key={m.id}
              type="button"
              role="tab"
              aria-selected={i === modelIdx}
              className={`sf-btn${i === modelIdx ? ' sf-btn-accent' : ''}`}
              style={{ padding: '5px 10px', fontSize: 11 }}
              onClick={() => selectModel(i)}
            >
              {m.tab}
            </button>
          ))}
        </div>
      </div>

      <div
        className="sf-3d-viewport"
        style={{ height: compact ? 290 : 420, cursor: 'grab' }}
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
              initial={reduced ? false : { opacity: 0, scale: 1.05 }}
              animate={{ opacity: 1, scale: 1 }}
              exit={reduced ? undefined : { opacity: 0, scale: 0.97 }}
              transition={{ duration: 0.4, ease: [0.22, 1, 0.36, 1] }}
              className="sf-3d-plate-layer"
            >
              <motion.img
                src={model.src}
                alt={model.title}
                draggable={false}
                decoding="async"
                loading={modelIdx === safeDefault ? 'eager' : 'lazy'}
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

      {/* Interactive Video Timeline Scrubber */}
      <div className="sf-3d-timeline">
        <button
          type="button"
          className="sf-3d-play-pill"
          onClick={() => {
            setPlaying((p) => !p);
            sfxSelect();
          }}
          aria-label={playing ? 'Pause 3D video orbit' : 'Play 3D video orbit'}
        >
          {playing ? '❚❚' : '▶'}
        </button>
        <span className="sf-3d-timecode">
          {formatClock(progress * CYCLE_DURATION_SEC)} / {formatClock(CYCLE_DURATION_SEC)}
        </span>
        <input
          type="range"
          min={0}
          max={1000}
          value={Math.round(progress * 1000)}
          aria-label="Scrub 3D video orbit timeline"
          className="sf-3d-scrub"
          onChange={(e) => {
            setPlaying(false);
            scrubTo(Number(e.target.value) / 1000);
          }}
        />
        <button type="button" className="sf-3d-speed" onClick={cycleSpeed} title="Playback speed">
          {speed}×
        </button>
        <label className="sf-3d-zoom-wrap" title="Optical zoom">
          <span>{Math.round(zoom * 100)}%</span>
          <input
            type="range"
            min={96}
            max={122}
            value={Math.round(zoom * 100)}
            aria-label="Camera zoom"
            className="sf-3d-zoom-range"
            onChange={(e) => setZoom(Number(e.target.value) / 100)}
          />
        </label>
      </div>

      {/* Camera Orbit Presets + Auto-Cycle + Specs Strip */}
      <div className="sf-3d-footer">
        <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', alignItems: 'center' }}>
          <button
            type="button"
            className={`sf-btn${autoCycle ? ' sf-btn-accent' : ''}`}
            style={{ padding: '5px 10px', fontSize: 11.5 }}
            onClick={() => {
              setAutoCycle((v) => !v);
              if (!playing) setPlaying(true);
              sfxSelect();
            }}
          >
            {autoCycle ? '⟳ Auto-Tour: On' : '⟳ Auto-Tour'}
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

const Interactive3DModelStage = memo(Interactive3DModelStageInner);
export default Interactive3DModelStage;
