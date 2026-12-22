'use client';
import { memo, useEffect, useRef, useState } from 'react';
import { Canvas, useFrame } from '@react-three/fiber';
import * as THREE from 'three';
import { useSafeReducedMotion } from '../lib/useSafeReducedMotion';
import { useHydrated } from '../lib/useHydrated';
import { useQuality } from '../quality';
import { cloneGltfScene, loadCachedGltf } from '../lib/gltfCache';
import RenderBoundary from './RenderBoundary';

export type BlenderUiElementId =
  | 'shield-beacon'
  | 'radar-gyro'
  | 'status-orb'
  | 'neural-core'
  | 'lock-vault'
  | 'packet-pulse';

const MODEL_META: Record<BlenderUiElementId, { url: string; accent: string; scale: number; label: string }> = {
  'shield-beacon': {
    url: '/models/ui-shield-beacon.glb',
    accent: '#22d3ee',
    scale: 1.08,
    label: '3D Shield Beacon UI Element',
  },
  'radar-gyro': {
    url: '/models/ui-radar-gyro.glb',
    accent: '#a855f7',
    scale: 1.12,
    label: '3D Radar Gyroscope UI Element',
  },
  'status-orb': {
    url: '/models/ui-status-orb.glb',
    accent: '#34d399',
    scale: 1.24,
    label: '3D Status Orb UI Element',
  },
  'neural-core': {
    url: '/models/ui-neural-core.glb',
    accent: '#f59e0b',
    scale: 1.14,
    label: '3D Neural Classifier Core UI Element',
  },
  'lock-vault': {
    url: '/models/ui-lock-vault.glb',
    accent: '#38bdf8',
    scale: 1.08,
    label: '3D Hardware Lock Vault UI Element',
  },
  'packet-pulse': {
    url: '/models/ui-packet-pulse.glb',
    accent: '#f43f5e',
    scale: 1.06,
    label: '3D Real-Time Alert Pulse UI Element',
  },
};

// Keep simultaneous mini WebGL UI canvases within browser context budget (16 max total).
const MAX_ACTIVE_UI_CANVASES = 6;
const leasedSlots = new Set<symbol>();
const slotListeners = new Set<() => void>();

function notifySlotListeners() {
  for (const fn of slotListeners) fn();
}

function tryAcquireWebglSlot(token: symbol): boolean {
  if (leasedSlots.has(token)) return true;
  if (leasedSlots.size >= MAX_ACTIVE_UI_CANVASES) return false;
  leasedSlots.add(token);
  return true;
}

function releaseWebglSlot(token: symbol) {
  if (leasedSlots.delete(token)) {
    notifySlotListeners();
  }
}

function AnimatedGlbUi({
  url,
  scale,
  reduced,
}: {
  url: string;
  scale: number;
  reduced: boolean;
}) {
  const [instance, setInstance] = useState<{ root: THREE.Group; mixer: THREE.AnimationMixer | null } | null>(null);
  const holderRef = useRef<THREE.Group>(null);

  useEffect(() => {
    let live = true;
    let activeMixer: THREE.AnimationMixer | null = null;
    loadCachedGltf(url)
      .then((gltf) => {
        if (!live) return;
        const root = cloneGltfScene(gltf);
        if (gltf.animations.length > 0) {
          activeMixer = new THREE.AnimationMixer(root);
          const action = activeMixer.clipAction(gltf.animations[0]);
          action.play();
        }
        setInstance({ root, mixer: activeMixer });
      })
      .catch(() => {
        /* fallback handled by parent */
      });
    return () => {
      live = false;
      activeMixer?.stopAllAction();
    };
  }, [url]);

  useFrame((_, delta) => {
    const dt = Math.min(0.05, delta);
    if (!reduced && instance?.mixer) {
      instance.mixer.update(dt);
    }
    if (!reduced && holderRef.current) {
      holderRef.current.rotation.y += dt * 0.25;
    }
  });

  if (!instance) return null;
  return (
    <group ref={holderRef} scale={scale}>
      <primitive object={instance.root} />
    </group>
  );
}

function SvgFallback({ id, size }: { id: BlenderUiElementId; size: number }) {
  const color = MODEL_META[id].accent;
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 80 80"
      fill="none"
      aria-hidden="true"
      style={{ display: 'block' }}
    >
      <circle cx="40" cy="40" r="32" stroke={color} strokeOpacity="0.35" strokeWidth="1.5" strokeDasharray="6 6" />
      <circle cx="40" cy="40" r="21" stroke={color} strokeOpacity="0.7" strokeWidth="1.8" />
      {id === 'shield-beacon' && (
        <path d="M40 18l16 8v14c0 10-7 17-16 21-9-4-16-11-16-21V26l16-8z" stroke={color} strokeWidth="2.2" fill={`${color}22`} />
      )}
      {id === 'radar-gyro' && (
        <>
          <ellipse cx="40" cy="40" rx="28" ry="11" stroke="#a855f7" strokeWidth="1.8" transform="rotate(-28 40 40)" />
          <circle cx="40" cy="40" r="6" fill={color} />
        </>
      )}
      {id === 'status-orb' && <polygon points="40,22 56,40 40,58 24,40" stroke={color} strokeWidth="2" fill={`${color}33`} />}
      {id === 'neural-core' && (
        <>
          <polygon points="40,18 58,40 40,62 22,40" stroke="#a855f7" strokeWidth="2" fill={`${color}26`} />
          <circle cx="40" cy="18" r="3.5" fill={color} />
          <circle cx="58" cy="40" r="3.5" fill={color} />
          <circle cx="40" cy="62" r="3.5" fill={color} />
          <circle cx="22" cy="40" r="3.5" fill={color} />
        </>
      )}
      {id === 'lock-vault' && (
        <>
          <path d="M30 35v-7a10 10 0 0 1 20 0v7" stroke="#f59e0b" strokeWidth="2.4" strokeLinecap="round" />
          <rect x="26" y="35" width="28" height="22" rx="4" stroke={color} strokeWidth="2.2" fill={`${color}22`} />
          <circle cx="40" cy="46" r="3" fill="#f59e0b" />
        </>
      )}
      {id === 'packet-pulse' && (
        <>
          <ellipse cx="40" cy="44" rx="24" ry="9" stroke="#22d3ee" strokeWidth="1.8" />
          <polygon points="40,20 49,33 40,46 31,33" stroke={color} strokeWidth="2" fill={`${color}44`} />
        </>
      )}
    </svg>
  );
}

function BlenderUiElementInner({
  id,
  size = 96,
  className,
}: {
  id: BlenderUiElementId;
  size?: number;
  className?: string;
}) {
  const reduced = useSafeReducedMotion();
  const hydrated = useHydrated();
  const quality = useQuality();
  const hostRef = useRef<HTMLDivElement>(null);
  const [active, setActive] = useState(false);
  const [hasSlot, setHasSlot] = useState(false);
  const tokenRef = useRef<symbol>(Symbol('ui-3d'));

  useEffect(() => {
    const el = hostRef.current;
    if (!el) return;
    let inView = false;
    const sync = () => setActive(inView && document.visibilityState === 'visible');
    const io =
      typeof IntersectionObserver !== 'undefined'
        ? new IntersectionObserver(
            (entries) => {
              inView = entries.some((e) => e.isIntersecting);
              sync();
            },
            { rootMargin: '80px' },
          )
        : null;
    io?.observe(el);
    document.addEventListener('visibilitychange', sync);
    return () => {
      io?.disconnect();
      document.removeEventListener('visibilitychange', sync);
    };
  }, []);

  const meta = MODEL_META[id];
  const allowWebgl = hydrated && !reduced && quality.tier !== 'low';
  const wantsSlot = allowWebgl && active;

  useEffect(() => {
    const token = tokenRef.current;
    if (!wantsSlot) {
      releaseWebglSlot(token);
      setHasSlot(false);
      return;
    }
    const attempt = () => setHasSlot(tryAcquireWebglSlot(token));
    attempt();
    slotListeners.add(attempt);
    return () => {
      slotListeners.delete(attempt);
      releaseWebglSlot(token);
    };
  }, [wantsSlot]);

  return (
    <div
      ref={hostRef}
      className={className}
      aria-label={meta.label}
      style={{
        width: size,
        height: size,
        position: 'relative',
        flexShrink: 0,
        display: 'grid',
        placeItems: 'center',
      }}
    >
      {wantsSlot && hasSlot ? (
        <RenderBoundary label={`ui-3d-${id}`} fallback={<SvgFallback id={id} size={size} />}>
          <Canvas
            dpr={[1, 1.5]}
            frameloop="always"
            camera={{ position: [0, 0.35, 3.6], fov: 38 }}
            gl={{
              antialias: true,
              alpha: true,
              powerPreference: 'default',
              toneMapping: THREE.ACESFilmicToneMapping,
              toneMappingExposure: 1.15,
            }}
            style={{ width: '100%', height: '100%' }}
          >
            <ambientLight intensity={0.75} />
            <directionalLight position={[4, 6, 4]} intensity={1.8} color="#f8fafc" />
            <pointLight position={[-3, -2, 3]} intensity={14} color={meta.accent} />
            <AnimatedGlbUi url={meta.url} scale={meta.scale} reduced={reduced} />
          </Canvas>
        </RenderBoundary>
      ) : (
        <SvgFallback id={id} size={size} />
      )}
    </div>
  );
}

export const BlenderUiElement = memo(BlenderUiElementInner);
export default BlenderUiElement;
