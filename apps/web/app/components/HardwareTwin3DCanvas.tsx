'use client';
import { memo, useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Canvas, useFrame, useThree } from '@react-three/fiber';
import * as THREE from 'three';
import { useQuality } from '../quality';
import { cloneGltfScene, loadCachedGltf } from '../lib/gltfCache';
import RenderBoundary from './RenderBoundary';
import { RoomEnvRig } from '../lib/threeEnv';

export type HardwareModelId =
  | 'gateway-pcb'
  | 'silicon-die'
  | 'sdr-rf'
  | 'ecu-glitch'
  | 'tpm-enclave'
  | 'fido-uefi';

type CanvasProps = {
  modelId: HardwareModelId;
  zoom?: number;
  speed?: number;
  exploded?: boolean;
  reduced: boolean;
  active: boolean;
  transitionPulse: number;
  hybridOverlay?: boolean;
};

// Reusable subtle holographic reticle scanner (clean over photographic plates, never blocks hardware)
function HoloPedestal({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const outerRef = useRef<THREE.Mesh>(null);
  const innerRef = useRef<THREE.Mesh>(null);
  const scanRef = useRef<THREE.Mesh>(null);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (outerRef.current) outerRef.current.rotation.z += delta * 0.12;
    if (innerRef.current) innerRef.current.rotation.z -= delta * 0.2;
    if (scanRef.current) {
      const targetY = Math.sin(t * 0.9) * (exploded ? 0.85 : 0.4);
      scanRef.current.position.y += (targetY - scanRef.current.position.y) * Math.min(1, delta * 5);
    }
  });

  return (
    <group>
      <group position={[0, -1.25, 0]} rotation={[-Math.PI / 2, 0, 0]}>
        <mesh ref={outerRef}>
          <ringGeometry args={[2.25, 2.28, 72]} />
          <meshBasicMaterial color="#22d3ee" transparent opacity={0.22} side={THREE.DoubleSide} depthWrite={false} />
        </mesh>
        <mesh ref={innerRef}>
          <ringGeometry args={[1.65, 1.67, 64, 1, 0, Math.PI * 1.25]} />
          <meshBasicMaterial color="#a855f7" transparent opacity={0.26} side={THREE.DoubleSide} depthWrite={false} />
        </mesh>
      </group>
      {/* Gossamer perimeter telemetry sweep ring */}
      <mesh ref={scanRef} rotation={[-Math.PI / 2, 0, 0]}>
        <ringGeometry args={[1.82, 1.85, 64]} />
        <meshBasicMaterial
          color="#67e8f9"
          transparent
          opacity={0.14}
          side={THREE.DoubleSide}
          depthWrite={false}
          blending={THREE.AdditiveBlending}
        />
      </mesh>
    </group>
  );
}

// 01: Industrial Gateway PCB & JTAG Bus
function GatewayPcbModel({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const rotorRef = useRef<THREE.Group>(null);
  const pulseRef = useRef<THREE.Mesh>(null);
  const pulse2Ref = useRef<THREE.Mesh>(null);
  const layerRef = useRef<THREE.Group>(null);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (rotorRef.current) rotorRef.current.rotation.y += delta * 4.5;
    if (layerRef.current) {
      const target = exploded ? 0.44 : 0.08;
      layerRef.current.position.y += (target - layerRef.current.position.y) * Math.min(1, delta * 5.5);
    }
    if (pulseRef.current) {
      const u = (t * 0.55) % 1;
      pulseRef.current.position.set(-1.35 + u * 2.7, 0.14, -0.52);
    }
    if (pulse2Ref.current) {
      const u = (t * 0.42 + 0.5) % 1;
      pulse2Ref.current.position.set(1.25 - u * 2.5, 0.14, 0.52);
    }
  });

  return (
    <group>
      {/* Base fiberglass PCB */}
      <mesh position={[0, -0.1, 0]}>
        <boxGeometry args={[3.2, 0.12, 2.05]} />
        <meshStandardMaterial color="#07192d" metalness={0.55} roughness={0.32} />
      </mesh>
      {/* Etched bus rails */}
      {[-0.52, -0.18, 0.22, 0.52].map((z, i) => (
        <mesh key={z} position={[0, -0.03, z]}>
          <boxGeometry args={[2.8, 0.015, 0.035]} />
          <meshStandardMaterial
            color={i % 2 === 0 ? '#22d3ee' : '#a855f7'}
            emissive={i % 2 === 0 ? '#22d3ee' : '#a855f7'}
            emissiveIntensity={1.15}
          />
        </mesh>
      ))}
      {/* Data packets moving along traces */}
      <mesh ref={pulseRef}>
        <sphereGeometry args={[0.055, 12, 12]} />
        <meshBasicMaterial color="#67e8f9" />
      </mesh>
      <mesh ref={pulse2Ref}>
        <sphereGeometry args={[0.055, 12, 12]} />
        <meshBasicMaterial color="#c084fc" />
      </mesh>

      {/* Dual-row JTAG / UART pins */}
      <group position={[-1.08, 0.08, 0.55]}>
        {Array.from({ length: 10 }, (_, idx) => {
          const col = idx % 5;
          const row = Math.floor(idx / 5);
          return (
            <mesh key={idx} position={[(col - 2) * 0.13, 0.08, (row - 0.5) * 0.14]}>
              <cylinderGeometry args={[0.02, 0.02, 0.26, 8]} />
              <meshStandardMaterial color="#f59e0b" metalness={0.9} roughness={0.18} emissive="#f59e0b" emissiveIntensity={0.25} />
            </mesh>
          );
        })}
      </group>

      {/* Port cluster edge (RJ45 / USB-C shields) */}
      {[-0.55, 0, 0.55].map((z) => (
        <mesh key={z} position={[1.45, 0.08, z]}>
          <boxGeometry args={[0.38, 0.24, 0.34]} />
          <meshStandardMaterial color="#334155" metalness={0.85} roughness={0.22} />
        </mesh>
      ))}

      {/* Explodable SoC + Heatsink + Fan assembly */}
      <group ref={layerRef} position={[0.1, 0.2, -0.05]}>
        <mesh position={[0, 0, 0]}>
          <boxGeometry args={[0.92, 0.12, 0.92]} />
          <meshStandardMaterial color="#0f172a" metalness={0.75} roughness={0.25} />
        </mesh>
        {[-0.3, -0.15, 0, 0.15, 0.3].map((z) => (
          <mesh key={z} position={[0, 0.14, z]}>
            <boxGeometry args={[0.84, 0.16, 0.04]} />
            <meshStandardMaterial color="#1e293b" metalness={0.88} roughness={0.18} />
          </mesh>
        ))}
        <group ref={rotorRef} position={[0, 0.26, 0]}>
          <mesh>
            <cylinderGeometry args={[0.14, 0.14, 0.06, 16]} />
            <meshStandardMaterial color="#22d3ee" emissive="#22d3ee" emissiveIntensity={0.85} />
          </mesh>
          {[0, 1, 2, 3].map((k) => (
            <mesh key={k} rotation={[0, (k * Math.PI) / 2, 0]}>
              <boxGeometry args={[0.68, 0.02, 0.08]} />
              <meshStandardMaterial color="#38bdf8" metalness={0.6} roughness={0.25} />
            </mesh>
          ))}
        </group>
      </group>
    </group>
  );
}

// 02: Decapsulated Cortex SoC & Faraday Array
function SiliconDieModel({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const ring1 = useRef<THREE.Mesh>(null);
  const ring2 = useRef<THREE.Mesh>(null);
  const topDie = useRef<THREE.Group>(null);

  useFrame((_, delta) => {
    if (reduced) return;
    if (ring1.current) ring1.current.rotation.y += delta * 0.7;
    if (ring2.current) ring2.current.rotation.x -= delta * 0.55;
    if (topDie.current) {
      const target = exploded ? 0.52 : 0.12;
      topDie.current.position.y += (target - topDie.current.position.y) * Math.min(1, delta * 5);
    }
  });

  return (
    <group>
      {/* Interposer substrate */}
      <mesh position={[0, -0.2, 0]}>
        <boxGeometry args={[2.5, 0.14, 2.5]} />
        <meshStandardMaterial color="#09152b" metalness={0.7} roughness={0.25} />
      </mesh>
      {/* SPI Flash Memory Cubes */}
      {[
        [-0.85, -0.85],
        [0.85, -0.85],
        [-0.85, 0.85],
        [0.85, 0.85],
      ].map(([x, z], idx) => (
        <mesh key={idx} position={[x, -0.02, z]}>
          <boxGeometry args={[0.45, 0.22, 0.45]} />
          <meshStandardMaterial color="#1e1b4b" metalness={0.8} roughness={0.2} emissive="#6366f1" emissiveIntensity={0.35} />
        </mesh>
      ))}
      {/* Glowing Silicon Die Core */}
      <group ref={topDie} position={[0, 0.22, 0]}>
        <mesh>
          <boxGeometry args={[1.05, 0.16, 1.05]} />
          <meshStandardMaterial color="#0891b2" metalness={0.92} roughness={0.1} emissive="#22d3ee" emissiveIntensity={0.75} />
        </mesh>
        <mesh position={[0, 0.12, 0]}>
          <octahedronGeometry args={[0.34, 0]} />
          <meshStandardMaterial color="#a855f7" emissive="#c084fc" emissiveIntensity={1.45} wireframe />
        </mesh>
      </group>
      {/* Faraday gyroscope rings */}
      <mesh ref={ring1} rotation={[Math.PI / 5, 0, 0]}>
        <torusGeometry args={[1.55, 0.024, 12, 64]} />
        <meshStandardMaterial color="#22d3ee" emissive="#22d3ee" emissiveIntensity={1.2} />
      </mesh>
      <mesh ref={ring2} rotation={[-Math.PI / 4, Math.PI / 6, 0]}>
        <torusGeometry args={[1.76, 0.02, 12, 64]} />
        <meshStandardMaterial color="#a855f7" emissive="#a855f7" emissiveIntensity={1.0} />
      </mesh>
    </group>
  );
}

// 03: SDR Wireless RF Array
function SdrRfModel({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const wave1 = useRef<THREE.Mesh>(null);
  const wave2 = useRef<THREE.Mesh>(null);
  const shield = useRef<THREE.Mesh>(null);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    const animateWave = (m: THREE.Mesh | null, offset: number) => {
      if (!m) return;
      const p = (t * 0.55 + offset) % 1;
      const s = 0.55 + p * 1.9;
      m.scale.set(s, s, s);
      (m.material as THREE.MeshBasicMaterial).opacity = (1 - p) * 0.6;
    };
    animateWave(wave1.current, 0);
    animateWave(wave2.current, 0.5);
    if (shield.current) {
      const target = exploded ? 0.55 : 0.18;
      shield.current.position.y += (target - shield.current.position.y) * Math.min(1, delta * 5);
    }
  });

  return (
    <group>
      {/* Anodized SDR Chassis */}
      <mesh position={[0, -0.15, 0]}>
        <boxGeometry args={[2.6, 0.34, 1.55]} />
        <meshStandardMaterial color="#0f172a" metalness={0.85} roughness={0.22} />
      </mesh>
      {/* Explodable RF Can Shield */}
      <mesh ref={shield} position={[0, 0.25, 0]}>
        <boxGeometry args={[2.35, 0.08, 1.32]} />
        <meshStandardMaterial color="#0284c7" metalness={0.9} roughness={0.18} wireframe />
      </mesh>
      {/* Dual Articulated SMA Antennas */}
      {[-0.78, 0.78].map((x, idx) => (
        <group key={x} position={[x, 0.05, -0.55]} rotation={[0.14, 0, idx === 0 ? 0.14 : -0.14]}>
          <mesh position={[0, 0.08, 0]}>
            <cylinderGeometry args={[0.09, 0.09, 0.18, 16]} />
            <meshStandardMaterial color="#f59e0b" metalness={0.95} roughness={0.15} />
          </mesh>
          <mesh position={[0, 0.75, 0]}>
            <cylinderGeometry args={[0.045, 0.07, 1.25, 16]} />
            <meshStandardMaterial color="#1e293b" metalness={0.6} roughness={0.35} />
          </mesh>
          <mesh position={[0, 1.4, 0]}>
            <sphereGeometry args={[0.075, 14, 14]} />
            <meshStandardMaterial color="#22d3ee" emissive="#22d3ee" emissiveIntensity={1.6} />
          </mesh>
        </group>
      ))}
      {/* Expanding RF Wave Shells */}
      <mesh ref={wave1} position={[0, 0.85, -0.5]} rotation={[Math.PI / 2, 0, 0]}>
        <torusGeometry args={[1, 0.025, 12, 64]} />
        <meshBasicMaterial color="#22d3ee" transparent opacity={0.5} blending={THREE.AdditiveBlending} />
      </mesh>
      <mesh ref={wave2} position={[0, 0.85, -0.5]} rotation={[Math.PI / 2, 0, 0]}>
        <torusGeometry args={[1, 0.025, 12, 64]} />
        <meshBasicMaterial color="#a855f7" transparent opacity={0.5} blending={THREE.AdditiveBlending} />
      </mesh>
    </group>
  );
}

// 04: Automotive CAN-FD ECU Fault-Injection Rig
function EcuGlitchModel({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const armRef = useRef<THREE.Group>(null);
  const beamRef = useRef<THREE.Mesh>(null);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (armRef.current) {
      armRef.current.position.x = Math.sin(t * 0.9) * 0.45;
      armRef.current.position.y = (exploded ? 0.92 : 0.64) + Math.sin(t * 1.4) * 0.05;
    }
    if (beamRef.current) {
      const targetScale = 0.8 + Math.sin(t * 8) * 0.2;
      beamRef.current.scale.set(targetScale, 1, targetScale);
      beamRef.current.position.y = exploded ? 0.42 : 0.28;
    }
    void delta;
  });

  return (
    <group>
      <mesh position={[0, -0.22, 0]}>
        <boxGeometry args={[2.9, 0.24, 1.9]} />
        <meshStandardMaterial color="#111827" metalness={0.82} roughness={0.28} />
      </mesh>
      {/* BGA target die */}
      <mesh position={[0, -0.02, 0]}>
        <boxGeometry args={[0.9, 0.14, 0.9]} />
        <meshStandardMaterial color="#0f172a" metalness={0.85} roughness={0.2} />
      </mesh>
      {/* Crowbar shunt copper rails */}
      {[-1.1, 1.1].map((x) => (
        <mesh key={x} position={[x, -0.04, 0]}>
          <boxGeometry args={[0.25, 0.12, 1.4]} />
          <meshStandardMaterial color="#f59e0b" metalness={0.92} roughness={0.18} />
        </mesh>
      ))}
      {/* Articulating Optical Laser Gantry */}
      <group ref={armRef} position={[0, 0.72, 0]}>
        <mesh>
          <cylinderGeometry args={[0.22, 0.16, 0.36, 16]} />
          <meshStandardMaterial color="#1e293b" metalness={0.9} roughness={0.2} />
        </mesh>
        <mesh position={[0, -0.24, 0]}>
          <coneGeometry args={[0.11, 0.2, 16]} />
          <meshStandardMaterial color="#22d3ee" emissive="#22d3ee" emissiveIntensity={1.4} />
        </mesh>
      </group>
      {/* Laser glitch optical beam */}
      <mesh ref={beamRef} position={[0, 0.32, 0]}>
        <cylinderGeometry args={[0.022, 0.045, 0.72, 12]} />
        <meshBasicMaterial color="#67e8f9" transparent opacity={0.8} blending={THREE.AdditiveBlending} />
      </mesh>
    </group>
  );
}

// 05: Edge TPM 2.0 Sapphire Enclave
function TpmEnclaveModel({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const prismRef = useRef<THREE.Mesh>(null);
  const cageRef = useRef<THREE.Mesh>(null);
  const ringsRef = useRef<THREE.Group>(null);
  const tmpScale = useMemo(() => new THREE.Vector3(1, 1, 1), []);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (prismRef.current) {
      prismRef.current.rotation.y += delta * 0.6;
      prismRef.current.position.y = 0.25 + Math.sin(t * 1.5) * 0.08;
    }
    if (cageRef.current) {
      cageRef.current.rotation.y -= delta * 0.35;
      const targetScale = exploded ? 1.25 : 0.96;
      tmpScale.setScalar(targetScale);
      cageRef.current.scale.lerp(tmpScale, Math.min(1, delta * 5));
    }
    if (ringsRef.current) {
      ringsRef.current.rotation.y += delta * 0.4;
    }
  });

  return (
    <group>
      <mesh position={[0, -0.45, 0]}>
        <cylinderGeometry args={[1.35, 1.55, 0.2, 32]} />
        <meshStandardMaterial color="#0b1329" metalness={0.8} roughness={0.25} />
      </mesh>
      <mesh ref={prismRef} position={[0, 0.25, 0]}>
        <octahedronGeometry args={[0.68, 0]} />
        <meshStandardMaterial
          color="#0284c7"
          emissive="#22d3ee"
          emissiveIntensity={0.95}
          metalness={0.35}
          roughness={0.1}
        />
      </mesh>
      <mesh ref={cageRef} position={[0, 0.25, 0]}>
        <icosahedronGeometry args={[0.98, 1]} />
        <meshBasicMaterial color="#a855f7" wireframe transparent opacity={0.65} />
      </mesh>
      <group ref={ringsRef}>
        {[-0.1, 0.25, 0.6].map((y, idx) => (
          <mesh key={y} position={[0, y, 0]} rotation={[Math.PI / 2, 0, idx * 0.4]}>
            <torusGeometry args={[1.28 - idx * 0.14, 0.02, 10, 48]} />
            <meshStandardMaterial color={idx === 1 ? '#a855f7' : '#22d3ee'} emissive={idx === 1 ? '#a855f7' : '#22d3ee'} emissiveIntensity={1.1} />
          </mesh>
        ))}
      </group>
    </group>
  );
}

// 06: Zero-Trust FIDO2 Key + UEFI SPI Cradle
function FidoUefiModel({ exploded, reduced }: { exploded: boolean; reduced: boolean }) {
  const keyRef = useRef<THREE.Group>(null);
  const haloRef = useRef<THREE.Mesh>(null);

  useFrame((state, delta) => {
    if (reduced) return;
    const t = state.clock.elapsedTime;
    if (keyRef.current) {
      const targetX = exploded ? -0.35 + Math.sin(t * 1.3) * 0.14 : -0.1;
      keyRef.current.position.x += (targetX - keyRef.current.position.x) * Math.min(1, delta * 5);
    }
    if (haloRef.current) haloRef.current.rotation.z += delta * 1.1;
  });

  return (
    <group>
      {/* SPI UEFI Dock Cradle */}
      <mesh position={[0.45, -0.2, 0]}>
        <boxGeometry args={[1.85, 0.36, 1.45]} />
        <meshStandardMaterial color="#0f172a" metalness={0.84} roughness={0.22} />
      </mesh>
      {/* SPI Chip Socket */}
      <mesh position={[0.58, 0.06, 0]}>
        <boxGeometry args={[0.85, 0.18, 0.85]} />
        <meshStandardMaterial color="#1e293b" metalness={0.9} roughness={0.18} />
      </mesh>
      {/* FIDO2 Cryptographic Key */}
      <group ref={keyRef} position={[-0.2, 0.08, 0]}>
        <mesh position={[-0.7, 0, 0]}>
          <boxGeometry args={[1.15, 0.18, 0.56]} />
          <meshStandardMaterial color="#334155" metalness={0.92} roughness={0.16} />
        </mesh>
        <mesh position={[0.02, 0, 0]}>
          <boxGeometry args={[0.32, 0.12, 0.34]} />
          <meshStandardMaterial color="#f59e0b" metalness={0.95} roughness={0.12} />
        </mesh>
        <mesh position={[-0.55, 0.11, 0]}>
          <cylinderGeometry args={[0.14, 0.14, 0.04, 24]} />
          <meshStandardMaterial color="#22d3ee" emissive="#22d3ee" emissiveIntensity={1.5} />
        </mesh>
      </group>
      {/* P-256 Attestation Ring */}
      <mesh ref={haloRef} position={[0.45, 0.36, 0]} rotation={[Math.PI / 2.2, 0, 0]}>
        <torusGeometry args={[1.15, 0.024, 12, 56]} />
        <meshStandardMaterial color="#34d399" emissive="#34d399" emissiveIntensity={1.2} />
      </mesh>
    </group>
  );
}

// Loads Blender/glTF 2.0 PBR hardware twin (.glb) with cached geometry/materials
// and plays its embedded AutoTour animation clip inside the shared R3F loop.
function GlbHardwareModel({
  modelId,
  reduced,
  onStatus,
  hybridOverlay = false,
}: {
  modelId: HardwareModelId;
  reduced: boolean;
  onStatus: (loaded: boolean) => void;
  hybridOverlay?: boolean;
}) {
  const holderRef = useRef<THREE.Group>(null);
  const mixerRef = useRef<THREE.AnimationMixer | null>(null);

  useEffect(() => {
    let live = true;
    onStatus(false);
    const url = `/models/${modelId}.glb`;
    loadCachedGltf(url)
      .then((gltf) => {
        if (!live || !holderRef.current) return;
        const holder = holderRef.current;
        while (holder.children.length > 0) holder.remove(holder.children[0]);
        const clone = cloneGltfScene(gltf);
        holder.add(clone);
        if (gltf.animations.length > 0) {
          const mixer = new THREE.AnimationMixer(clone);
          mixer.clipAction(gltf.animations[0]).play();
          mixerRef.current = mixer;
        } else {
          mixerRef.current = null;
        }
        onStatus(true);
      })
      .catch(() => {
        if (live) onStatus(false);
      });
    return () => {
      live = false;
      mixerRef.current?.stopAllAction();
      mixerRef.current = null;
    };
  }, [modelId, onStatus]);

  useFrame((_, delta) => {
    if (!reduced && mixerRef.current) {
      mixerRef.current.update(Math.min(0.05, delta));
    }
  });

  return <group ref={holderRef} scale={hybridOverlay ? 0.82 : 0.96} position={hybridOverlay ? [0, -0.1, 0] : [0, 0, 0]} />;
}

// Rig controlling 4K camera dolly-whip transition + autonomous 60fps orbital sway
function HardwareStageRig({
  modelId,
  zoom = 1.04,
  speed = 1,
  exploded = true,
  reduced,
  transitionPulse,
  hybridOverlay = false,
}: Omit<CanvasProps, 'active'>) {
  const rootRef = useRef<THREE.Group>(null);
  const pulseRef = useRef(0);
  const prevPulseRef = useRef(transitionPulse);
  const ringBurstRef = useRef<THREE.Mesh>(null);
  const camera = useThree((s) => s.camera as THREE.PerspectiveCamera);
  const [glbReady, setGlbReady] = useState(false);

  const handleGlbStatus = useCallback((loaded: boolean) => {
    setGlbReady(loaded);
  }, []);

  useEffect(() => {
    setGlbReady(false);
  }, [modelId]);

  useEffect(() => {
    if (transitionPulse !== prevPulseRef.current) {
      prevPulseRef.current = transitionPulse;
      pulseRef.current = 1;
    }
  }, [transitionPulse]);

  useFrame((state, delta) => {
    const dt = Math.min(0.08, delta);
    const t = state.clock.elapsedTime;
    if (pulseRef.current > 0.001) {
      pulseRef.current *= Math.exp(-dt * 4.5);
    } else {
      pulseRef.current = 0;
    }

    const k = pulseRef.current;
    // Autonomous cinematic camera dolly-whip + gentle orbital figure-8 breath
    const targetFov = 41 + k * 15 - (zoom - 1.03) * 24;
    if (Math.abs(camera.fov - targetFov) > 0.05) {
      camera.fov += (targetFov - camera.fov) * Math.min(1, dt * 7);
      camera.updateProjectionMatrix();
    }
    const swayY = reduced ? 0 : Math.sin(t * 0.42 * speed) * 0.24;
    const swayX = reduced ? 0 : Math.cos(t * 0.31 * speed) * 0.35;
    const targetZ = 5.4 / Math.max(0.85, zoom) - k * 1.15;
    camera.position.z += (targetZ - camera.position.z) * Math.min(1, dt * 7);
    camera.position.y += (1.52 + swayY - camera.position.y) * Math.min(1, dt * 6);
    camera.position.x += (swayX - camera.position.x) * Math.min(1, dt * 6);
    camera.lookAt(0, 0.06, 0);

    if (rootRef.current) {
      const targetRotY = (reduced ? 0.35 : t * 0.28 * speed) + k * 1.25;
      const targetRotX = 0.16 + (reduced ? 0 : Math.sin(t * 0.35 * speed) * 0.09);
      rootRef.current.rotation.y += (targetRotY - rootRef.current.rotation.y) * Math.min(1, dt * 6);
      rootRef.current.rotation.x += (targetRotX - rootRef.current.rotation.x) * Math.min(1, dt * 6);
    }

    if (ringBurstRef.current) {
      const scale = 0.6 + (1 - k) * 3.1;
      ringBurstRef.current.scale.set(scale, scale, scale);
      (ringBurstRef.current.material as THREE.MeshBasicMaterial).opacity = k * 0.85;
    }
  });

  const renderedModel = useMemo(() => {
    switch (modelId) {
      case 'gateway-pcb':
        return <GatewayPcbModel exploded={exploded} reduced={reduced} />;
      case 'silicon-die':
        return <SiliconDieModel exploded={exploded} reduced={reduced} />;
      case 'sdr-rf':
        return <SdrRfModel exploded={exploded} reduced={reduced} />;
      case 'ecu-glitch':
        return <EcuGlitchModel exploded={exploded} reduced={reduced} />;
      case 'tpm-enclave':
        return <TpmEnclaveModel exploded={exploded} reduced={reduced} />;
      case 'fido-uefi':
        return <FidoUefiModel exploded={exploded} reduced={reduced} />;
    }
  }, [modelId, exploded, reduced]);

  return (
    <>
      <group ref={rootRef}>
        {!hybridOverlay && (
          <GlbHardwareModel
            modelId={modelId}
            reduced={reduced}
            onStatus={handleGlbStatus}
            hybridOverlay={false}
          />
        )}
        {!hybridOverlay && !glbReady && renderedModel}
        <HoloPedestal exploded={exploded} reduced={reduced} />
      </group>
      {/* 4K Optical Transition Shockwave Ring */}
      <mesh ref={ringBurstRef} rotation={[Math.PI / 2, 0, 0]}>
        <ringGeometry args={[0.92, 1.0, 64]} />
        <meshBasicMaterial color="#67e8f9" transparent opacity={0} side={THREE.DoubleSide} blending={THREE.AdditiveBlending} />
      </mesh>
    </>
  );
}

function HardwareTwin3DCanvasInner(props: CanvasProps) {
  const q = useQuality();
  return (
    <RenderBoundary label="HardwareTwin3DCanvas">
      <Canvas
        dpr={q.dpr}
        frameloop={props.active && !props.reduced ? 'always' : 'demand'}
        camera={{ position: [0, 1.45, 5.45], fov: 42 }}
        gl={{
          antialias: true,
          alpha: !!props.hybridOverlay,
          powerPreference: 'high-performance',
          toneMapping: THREE.ACESFilmicToneMapping,
          toneMappingExposure: 1.02,
        }}
        onCreated={({ gl }) => {
          gl.outputColorSpace = THREE.SRGBColorSpace;
        }}
        style={{ position: 'absolute', inset: 0, width: '100%', height: '100%' }}
      >
        {!props.hybridOverlay && <color attach="background" args={['#020617']} />}
        <RoomEnvRig intensity={props.hybridOverlay ? 0.35 : 0.56} />
        <ambientLight intensity={props.hybridOverlay ? 0.25 : 0.42} />
        <pointLight position={[5, 6, 5]} intensity={34} color="#22d3ee" />
        <pointLight position={[-5, 2, -4]} intensity={28} color="#a855f7" />
        <directionalLight position={[0, 8, 4]} intensity={0.95} color="#e2e8f0" />
        <HardwareStageRig {...props} />
      </Canvas>
    </RenderBoundary>
  );
}

export default memo(HardwareTwin3DCanvasInner);
