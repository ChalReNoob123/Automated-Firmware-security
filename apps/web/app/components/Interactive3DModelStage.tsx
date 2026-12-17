'use client';
import dynamic from 'next/dynamic';
import { memo, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion, useMotionValue, useSpring, useTransform } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { useHydrated } from '../lib/useHydrated';
import { useQuality } from '../quality';
import { glassGlow } from './ui';
import type { HardwareModelId } from './HardwareTwin3DCanvas';

const HardwareTwin3DCanvas = dynamic(() => import('./HardwareTwin3DCanvas'));

type TransitionStyle = 'anamorphic' | 'iris' | 'prism';

type HardwareScene = {
  id: HardwareModelId;
  src: string;
  eyebrow: string;
  title: string;
  subtitle: string;
  transition: TransitionStyle;
};

const HARDWARE_SCENES: readonly HardwareScene[] = [
  {
    id: 'gateway-pcb',
    src: '/devices/reel-1.jpg',
    eyebrow: '3D AUTO-TOUR · EMBEDDED GATEWAY',
    title: 'Industrial Hub Cutaway & JTAG Bus',
    subtitle: 'Continuous volumetric orbit across SPI NOR flash traces, UART probes, and SoC symbolic cores.',
    transition: 'anamorphic',
  },
  {
    id: 'silicon-die',
    src: '/devices/reel-2.jpg',
    eyebrow: '3D AUTO-TOUR · SILICON & FLASH DIE',
    title: 'Decapsulated Cortex SoC & Faraday Array',
    subtitle: 'Exploded spatial strata inspecting kernel RWX bounds and AES-256-GCM sealed storage vaults.',
    transition: 'iris',
  },
  {
    id: 'sdr-rf',
    src: '/devices/reel-3.jpg',
    eyebrow: '3D AUTO-TOUR · SDR WIRELESS RIG',
    title: 'BLE / Zigbee / Z-Wave Protocol Harness',
    subtitle: 'Kinematic camera pass over dual SMA antennas, sub-GHz wave shells, and strict TLS 1.3 endpoints.',
    transition: 'prism',
  },
  {
    id: 'ecu-glitch',
    src: '/devices/reel-4.jpg',
    eyebrow: '3D AUTO-TOUR · AUTOMOTIVE CAN-FD ECU',
    title: 'Voltage Fault-Injection & BGA Probe Rig',
    subtitle: 'Optical laser alignment sweep and crowbar shunt telemetry across protected bootloader stages.',
    transition: 'anamorphic',
  },
  {
    id: 'tpm-enclave',
    src: '/devices/reel-5.jpg',
    eyebrow: '3D AUTO-TOUR · EDGE COMPUTE ENCLAVE',
    title: 'Autonomous SoC & Sapphire TPM 2.0 Vault',
    subtitle: 'Volumetric pass through hardware Root-of-Trust registers and active anti-tamper geodesic shields.',
    transition: 'iris',
  },
  {
    id: 'fido-uefi',
    src: '/devices/reel-6.jpg',
    eyebrow: '3D AUTO-TOUR · ZERO-TRUST AUTH BENCH',
    title: 'FIDO2 Hardware Token & SPI UEFI Cradle',
    subtitle: 'Combined cryptographic key attestation and measured boot verification for fleet nodes.',
    transition: 'prism',
  },
];

const TOUR_INTERVAL_MS = 6500;

function Interactive3DModelStageInner({
  compact = false,
  defaultIndex = 0,
  heading,
}: {
  compact?: boolean;
  defaultIndex?: number;
  heading?: string;
}) {
  const reduced = useSafeReducedMotion();
  const hydrated = useHydrated();
  const quality = useQuality();
  const safeDefault = Math.max(0, Math.min(HARDWARE_SCENES.length - 1, defaultIndex));
  const [sceneIdx, setSceneIdx] = useState(safeDefault);
  const [transitionPulse, setTransitionPulse] = useState(0);
  const [stageActive, setStageActive] = useState(false);
  const stageRef = useRef<HTMLElement>(null);

  // Smooth GPU-composited motion values for parallax — never triggers React re-renders per frame.
  const rawRx = useMotionValue(0);
  const rawRy = useMotionValue(0);
  const rx = useSpring(rawRx, { stiffness: 70, damping: 20, mass: 0.9 });
  const ry = useSpring(rawRy, { stiffness: 70, damping: 20, mass: 0.9 });
  const parallaxX = useTransform(ry, [-16, 16], [-16, 16]);
  const parallaxY = useTransform(rx, [-16, 16], [14, -14]);

  // Continuous zero-control aesthetic auto-tour across all 6 twins
  useEffect(() => {
    if (reduced) return;
    let timer = 0;
    const start = () => {
      if (document.visibilityState !== 'visible' || timer) return;
      timer = window.setInterval(() => {
        setSceneIdx((curr) => (curr + 1) % HARDWARE_SCENES.length);
        setTransitionPulse((p) => p + 1);
      }, TOUR_INTERVAL_MS);
    };
    const stop = () => {
      if (timer) {
        window.clearInterval(timer);
        timer = 0;
      }
    };
    const onVis = () => {
      if (document.visibilityState === 'visible') start();
      else stop();
    };
    document.addEventListener('visibilitychange', onVis);
    start();
    return () => {
      stop();
      document.removeEventListener('visibilitychange', onVis);
    };
  }, [reduced]);

  // Kinematic camera breath + IntersectionObserver / visibilitychange GPU pause guard
  useEffect(() => {
    const el = stageRef.current;
    let inView = true;
    let raf = 0;
    let alive = true;
    const t0 = performance.now();

    let lastTick = 0;
    const tick = (now: number) => {
      raf = 0;
      if (!alive || reduced || !inView || document.visibilityState !== 'visible') return;
      if (now - lastTick >= 32) {
        lastTick = now;
        const t = (now - t0) / 1000;
        rawRy.set(Math.sin(t * 0.42) * 6.5);
        rawRx.set(Math.cos(t * 0.31) * 4.0 + 1.5);
      }
      raf = requestAnimationFrame(tick);
    };

    const syncVisibility = () => {
      const visible = document.visibilityState === 'visible';
      setStageActive(inView && visible);
      if (alive && !reduced && inView && visible && !raf) {
        raf = requestAnimationFrame(tick);
      } else if (!inView || !visible) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    };

    const io =
      el && typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((e) => e.isIntersecting);
              syncVisibility();
            },
            { rootMargin: '120px' },
          )
        : null;

    if (io && el) io.observe(el);
    document.addEventListener('visibilitychange', syncVisibility);
    syncVisibility();
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io?.disconnect();
      document.removeEventListener('visibilitychange', syncVisibility);
    };
  }, [reduced, rawRx, rawRy]);

  const scene = HARDWARE_SCENES[sceneIdx] ?? HARDWARE_SCENES[0];

  return (
    <section
      ref={stageRef}
      className="sf-glass sf-3d-shell sf-3d-shell--cinema"
      aria-label={heading ?? '3D Hardware Auto-Tour Stage'}
      onPointerMove={(e) => {
        const el = e.currentTarget;
        const rect = el.getBoundingClientRect();
        el.style.setProperty('--gx', `${e.clientX - rect.left}px`);
        el.style.setProperty('--gy', `${e.clientY - rect.top}px`);
        if (reduced) return;
        const nx = ((e.clientX - rect.left) / Math.max(1, rect.width) - 0.5) * 2;
        const ny = ((e.clientY - rect.top) / Math.max(1, rect.height) - 0.5) * 2;
        rawRy.set(nx * 8);
        rawRx.set(-ny * 5);
      }}
    >
      <div
        className="sf-3d-viewport sf-3d-viewport--cinema"
        style={{ height: compact ? 310 : 460 }}
      >
        <motion.div
          className="sf-3d-card"
          style={
            reduced
              ? undefined
              : {
                  rotateX: rx,
                  rotateY: ry,
                  transformPerspective: 1500,
                  transformStyle: 'preserve-3d',
                }
          }
        >
          {/* Ambient Hardware Plate Backdrop with 4K Cinema Transition */}
          <AnimatePresence mode="wait">
            <motion.div
              key={`${scene.id}-${transitionPulse}`}
              initial={
                reduced
                  ? false
                  : scene.transition === 'iris'
                    ? { opacity: 0, scale: 1.15, clipPath: 'circle(8% at 50% 50%)' }
                    : scene.transition === 'prism'
                      ? { opacity: 0, x: 40, scale: 1.07, skewX: -3 }
                      : { opacity: 0, scale: 1.08 }
              }
              animate={{ opacity: 1, scale: 1, x: 0, skewX: 0, clipPath: 'circle(90% at 50% 50%)' }}
              exit={
                reduced
                  ? undefined
                  : scene.transition === 'iris'
                    ? { opacity: 0, scale: 0.9, clipPath: 'circle(4% at 50% 50%)' }
                    : scene.transition === 'prism'
                      ? { opacity: 0, x: -40, scale: 0.96, skewX: 3 }
                      : { opacity: 0, scale: 0.95 }
              }
              transition={{ duration: 0.85, ease: [0.22, 1, 0.36, 1] }}
              className="sf-3d-plate-layer"
            >
              <motion.img
                src={scene.src}
                alt=""
                draggable={false}
                decoding="async"
                loading={sceneIdx === safeDefault ? 'eager' : 'lazy'}
                className={`sf-3d-img${!reduced ? ' sf-3d-kenburns' : ''}`}
                style={reduced ? undefined : { x: parallaxX, y: parallaxY }}
              />
              <div className="sf-3d-vignette" aria-hidden />
            </motion.div>
          </AnimatePresence>

          {/* True Real-Time 3D WebGL Hardware Twin Video Engine */}
          <div className="sf-3d-webgl-layer" aria-hidden="true">
            {hydrated && (
              <HardwareTwin3DCanvas
                modelId={scene.id}
                zoom={1.05}
                speed={1}
                exploded
                reduced={reduced}
                active={stageActive}
                transitionPulse={transitionPulse}
                hybridOverlay
              />
            )}
          </div>

          {/* Subtle Holographic Grid & Volumetric Scan Sweep */}
          <div className="sf-3d-holo-grid" aria-hidden />
          {!reduced && <div className="sf-3d-scan-beam" aria-hidden />}

          {/* 4K Optical Transition Flare on autonomous scene advance */}
          {!reduced && transitionPulse > 0 && (
            <div
              key={`flare-${transitionPulse}`}
              className={`sf-4k-transition-flare sf-4k-transition-flare--${scene.transition}`}
              aria-hidden
            />
          )}
        </motion.div>

        {/* Minimal Floating Cinema HUD (Pure aesthetic telemetry, zero user controls) */}
        <div className="sf-3d-cinema-hud" aria-hidden>
          <div className="sf-3d-cinema-top">
            <span className="sf-3d-live-rec">
              <i className={!reduced ? 'on' : ''} />
              {quality.label} · AUTO-TOUR
            </span>
            <span className="sf-3d-cinema-counter">
              {String(sceneIdx + 1).padStart(2, '0')} / {String(HARDWARE_SCENES.length).padStart(2, '0')}
            </span>
          </div>

          <AnimatePresence mode="wait">
            <motion.div
              key={scene.id}
              initial={reduced ? false : { opacity: 0, y: 10 }}
              animate={{ opacity: 1, y: 0 }}
              exit={reduced ? undefined : { opacity: 0, y: -6 }}
              transition={{ duration: 0.5, ease: [0.22, 1, 0.36, 1] }}
              className="sf-3d-cinema-caption"
            >
              <div className="sf-caption-eyebrow">{scene.eyebrow}</div>
              <div className="sf-3d-cinema-title">{heading ? `${heading} · ${scene.title}` : scene.title}</div>
              <div className="sf-3d-cinema-sub">{scene.subtitle}</div>
            </motion.div>
          </AnimatePresence>

          {/* Passive auto-tour progress segments */}
          <div className="sf-3d-cinema-rail">
            {HARDWARE_SCENES.map((s, i) => (
              <span key={s.id} className={`sf-reel-seg${i === sceneIdx ? ' on' : ''}`} />
            ))}
          </div>
        </div>
        <div className="sf-reel-brackets" aria-hidden />
      </div>
    </section>
  );
}

const Interactive3DModelStage = memo(Interactive3DModelStageInner);
export default Interactive3DModelStage;
