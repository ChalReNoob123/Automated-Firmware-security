'use client';
import dynamic from 'next/dynamic';
import { memo, useEffect, useRef, useState } from 'react';
import { AnimatePresence, motion, useMotionValue, useSpring, useTransform } from 'framer-motion';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { useHydrated } from '../lib/useHydrated';
import type { HardwareModelId } from '../components/HardwareTwin3DCanvas';

const HardwareTwin3DCanvas = dynamic(() => import('../components/HardwareTwin3DCanvas'));

type AuthScene = {
  id: HardwareModelId;
  src: string;
  eyebrow: string;
  title: string;
  subtitle: string;
  transition: 'anamorphic' | 'iris' | 'prism';
};

const AUTH_SCENES: readonly AuthScene[] = [
  {
    id: 'fido-uefi',
    src: '/devices/reel-6.jpg',
    eyebrow: 'HARDWARE TOKEN & UEFI BENCH',
    title: 'Zero-Trust Key & SPI Cradle',
    subtitle: 'P-256 hardware attestation · Signed boot verification',
    transition: 'anamorphic',
  },
  {
    id: 'gateway-pcb',
    src: '/devices/reel-1.jpg',
    eyebrow: 'EMBEDDED GATEWAY TWIN',
    title: 'Industrial Hub & JTAG Bus',
    subtitle: 'Root-of-Trust probe isolation · Symbolic path audit',
    transition: 'iris',
  },
  {
    id: 'ecu-glitch',
    src: '/devices/reel-4.jpg',
    eyebrow: 'AUTOMOTIVE ECU RIG',
    title: 'CAN-FD Voltage Fault Injection',
    subtitle: '4.2ns crowbar optical alignment · BootGuard verification',
    transition: 'prism',
  },
  {
    id: 'tpm-enclave',
    src: '/devices/reel-5.jpg',
    eyebrow: 'EDGE TPM 2.0 ENCLAVE',
    title: 'Sapphire Cryptographic Vault',
    subtitle: 'Measured PCR attestation · Hardware-sealed tenant keys',
    transition: 'anamorphic',
  },
  {
    id: 'silicon-die',
    src: '/devices/reel-2.jpg',
    eyebrow: 'SILICON & FLASH DIE',
    title: 'Decapsulated Cortex & Faraday Array',
    subtitle: 'SPI NOR entropy carving · AES-256-GCM partitioned vault',
    transition: 'iris',
  },
  {
    id: 'sdr-rf',
    src: '/devices/reel-3.jpg',
    eyebrow: 'SDR WIRELESS HARNESS',
    title: 'BLE / Zigbee / Z-Wave RF Lab',
    subtitle: 'Differential protocol fuzzing · Strict TLS 1.3 pinning',
    transition: 'prism',
  },
];

const SLIDE_INTERVAL_MS = 6400;

function AuthVideoStageInner({ mode }: { mode: 'login' | 'signup' }) {
  const reduced = useSafeReducedMotion();
  const hydrated = useHydrated();
  const [sceneIdx, setSceneIdx] = useState(mode === 'login' ? 0 : 3);
  const [stageActive, setStageActive] = useState(true);
  const [txPulse, setTxPulse] = useState(0);
  const stageRef = useRef<HTMLDivElement>(null);

  // Subtle 3D orbital camera sway — initialized at 0 on SSR for exact hydration match.
  const rawRx = useMotionValue(0);
  const rawRy = useMotionValue(0);
  const rx = useSpring(rawRx, { stiffness: 75, damping: 20, mass: 0.9 });
  const ry = useSpring(rawRy, { stiffness: 75, damping: 20, mass: 0.9 });
  const panX = useTransform(ry, [-14, 14], [-22, 22]);
  const panY = useTransform(rx, [-14, 14], [18, -18]);
  const pointerOffset = useRef<{ x: number; y: number }>({ x: 0, y: 0 });

  // Automatic tour cycling across all 6 SentinelForge hardware plates
  useEffect(() => {
    if (reduced) return;
    let timer = 0;
    const start = () => {
      if (document.visibilityState !== 'visible' || timer) return;
      timer = window.setInterval(() => {
        setSceneIdx((curr) => (curr + 1) % AUTH_SCENES.length);
        setTxPulse((p) => p + 1);
      }, SLIDE_INTERVAL_MS);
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

  // Kinematic 3D orbit loop — pauses cleanly when hidden or off-screen
  useEffect(() => {
    if (reduced) return;
    const el = stageRef.current;
    let inView = true;
    let raf = 0;
    let alive = true;
    const t0 = performance.now();

    const onPointer = (e: PointerEvent) => {
      if (!window.innerWidth || !window.innerHeight) return;
      pointerOffset.current.x = (e.clientX / window.innerWidth - 0.5) * 6;
      pointerOffset.current.y = (e.clientY / window.innerHeight - 0.5) * 4;
    };

    const tick = (now: number) => {
      raf = 0;
      if (!alive || !inView || document.visibilityState !== 'visible') return;
      const t = (now - t0) / 1000;
      rawRy.set(Math.sin(t * 0.36) * 5.2 + pointerOffset.current.x);
      rawRx.set(Math.cos(t * 0.28) * 3.2 - pointerOffset.current.y);
      raf = requestAnimationFrame(tick);
    };

    const startLoop = () => {
      const visible = document.visibilityState === 'visible';
      setStageActive(inView && visible);
      if (alive && inView && visible && !raf) {
        raf = requestAnimationFrame(tick);
      }
    };

    const io =
      el && typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((e) => e.isIntersecting);
              setStageActive(inView && document.visibilityState === 'visible');
              if (inView) startLoop();
              else {
                cancelAnimationFrame(raf);
                raf = 0;
              }
            },
            { threshold: 0.01 },
          )
        : null;

    if (io && el) io.observe(el);
    document.addEventListener('visibilitychange', startLoop);
    window.addEventListener('pointermove', onPointer, { passive: true });
    startLoop();
    return () => {
      alive = false;
      cancelAnimationFrame(raf);
      io?.disconnect();
      document.removeEventListener('visibilitychange', startLoop);
      window.removeEventListener('pointermove', onPointer);
    };
  }, [reduced, rawRx, rawRy]);

  const scene = AUTH_SCENES[sceneIdx] ?? AUTH_SCENES[0];

  return (
    <div ref={stageRef} className="sf-auth-video-bg" aria-hidden="true">
      <motion.div
        className="sf-auth-video-plane"
        style={
          reduced
            ? undefined
            : {
                rotateX: rx,
                rotateY: ry,
                transformPerspective: 1600,
                transformStyle: 'preserve-3d',
              }
        }
      >
        <AnimatePresence mode="sync">
          <motion.div
            key={scene.id}
            initial={
              reduced
                ? false
                : scene.transition === 'iris'
                  ? { opacity: 0, scale: 1.15, clipPath: 'circle(10% at 62% 48%)' }
                  : scene.transition === 'prism'
                    ? { opacity: 0, x: 48, scale: 1.09, skewX: -3 }
                    : { opacity: 0, scale: 1.07 }
            }
            animate={{ opacity: 1, scale: 1.02, x: 0, skewX: 0, clipPath: 'circle(100% at 50% 50%)' }}
            exit={reduced ? undefined : { opacity: 0, scale: 0.96 }}
            transition={{ duration: 1.35, ease: [0.22, 1, 0.36, 1] }}
            className="sf-auth-video-frame"
          >
            <motion.img
              src={scene.src}
              alt=""
              decoding="async"
              loading="eager"
              className={`sf-auth-video-img${reduced ? '' : ' sf-3d-kenburns'}`}
              style={reduced ? undefined : { x: panX, y: panY }}
            />
          </motion.div>
        </AnimatePresence>

        {/* Clean Holographic Reticle Sweep Overlay (no opaque 3D model casting over photos) */}
        <div
          style={{
            position: 'absolute',
            inset: 0,
            opacity: reduced ? 0.16 : 0.32,
            mixBlendMode: 'screen',
            pointerEvents: 'none',
          }}
        >
          {hydrated && (
            <HardwareTwin3DCanvas
              modelId={scene.id}
              zoom={1.06}
              speed={0.85}
              exploded
              reduced={reduced}
              active={stageActive}
              transitionPulse={txPulse}
              hybridOverlay
            />
          )}
        </div>

        {/* 4K Optical Anamorphic Transition Flare on scene switch */}
        {!reduced && txPulse > 0 && (
          <div
            key={`auth-flare-${txPulse}`}
            className={`sf-4k-transition-flare sf-4k-transition-flare--${scene.transition}`}
          />
        )}

        {/* Subtle holographic depth mesh & slow scanline */}
        <div className="sf-auth-video-grid" />
        {!reduced && <div className="sf-auth-video-scan" />}
      </motion.div>

      {/* Multi-stop executive contrast scrim so text & frosted vault stay razor-sharp */}
      <div className={`sf-auth-video-scrim ${mode === 'signup' ? 'violet' : 'cyan'}`} />

      {/* Whisper-quiet bottom-left Auto-Tour caption */}
      <div className="sf-auth-video-caption">
        <span className="sf-auth-tour-dot" />
        <span className="sf-auth-tour-index">
          4K 3D-ORBIT · {String(sceneIdx + 1).padStart(2, '0')}/{String(AUTH_SCENES.length).padStart(2, '0')}
        </span>
        <span className="sf-auth-tour-sep">·</span>
        <span className="sf-auth-tour-title">{scene.title}</span>
        <span className="sf-auth-tour-sub">{scene.subtitle}</span>
      </div>
    </div>
  );
}

const AuthVideoStage = memo(AuthVideoStageInner);
export default AuthVideoStage;
