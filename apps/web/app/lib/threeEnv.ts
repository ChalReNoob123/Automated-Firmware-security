'use client';
import { useEffect } from 'react';
import { useThree } from '@react-three/fiber';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { textureCache } from './cacheMemory';

/**
 * Encodes a JS number to IEEE-754 binary16 (half-float) for native RGBA16F
 * floating-point HDR GPU textures without precision loss or banding.
 */
export function floatToHalf(val: number): number {
  const f32 = new Float32Array(1);
  const u32 = new Uint32Array(f32.buffer);
  f32[0] = val;
  const x = u32[0];
  let bits = (x >> 16) & 0x8000;
  let m = (x >> 12) & 0x07ff;
  const e = (x >> 23) & 0xff;
  if (e < 103) return bits;
  if (e > 142) {
    bits |= 0x7c00;
    bits |= e === 255 && x & 0x007fffff ? 1 : 0;
    return bits;
  }
  if (e < 113) {
    m |= 0x0800;
    bits |= (m >> (114 - e)) + ((m >> (113 - e)) & 1);
    return bits;
  }
  bits |= ((e - 112) << 10) | (m >> 1);
  bits += m & 1;
  return bits;
}

/**
 * Builds and caches an IEEE-754 Float32 Linear-HDR Equirectangular Studio Dome
 * (up to 14.0 linear peak radiance) for physically-based IBL & PMREM reflections.
 */
export function getHdrStudioFloatData(w = 512, h = 256): Float32Array {
  const key = `hdr-studio-f32:${w}x${h}`;
  const cached = textureCache.get(key) as Float32Array | undefined;
  if (cached) return cached;

  const data = new Float32Array(w * h * 4);
  const lights = [
    // Cyan key softbox
    { dx: 0.56, dy: 0.62, dz: -0.54, spread: 0.14, r: 0.55, g: 8.8, b: 12.2 },
    // Violet rim softbox
    { dx: -0.68, dy: 0.34, dz: -0.64, spread: 0.16, r: 6.4, g: 1.8, b: 11.4 },
    // Warm crisp specular reflector
    { dx: 0.18, dy: 0.88, dz: 0.44, spread: 0.1, r: 11.8, g: 10.6, b: 8.8 },
    // Lower cyan bounce fill
    { dx: -0.35, dy: -0.28, dz: 0.89, spread: 0.22, r: 0.45, g: 3.1, b: 4.4 },
  ];

  for (let y = 0; y < h; y++) {
    const v = y / (h - 1);
    const theta = (1 - v) * Math.PI;
    const sinT = Math.sin(theta);
    const cosT = Math.cos(theta);
    for (let x = 0; x < w; x++) {
      const u = x / (w - 1);
      const phi = u * Math.PI * 2;
      const dx = sinT * Math.cos(phi);
      const dy = cosT;
      const dz = sinT * Math.sin(phi);

      // Deep anodized base dome gradient + subtle horizon light ribbon
      const horizon = Math.exp(-Math.abs(dy + 0.04) * 5.2);
      const zenith = Math.max(0, dy);
      let r = 0.014 + zenith * 0.032 + horizon * 0.12;
      let g = 0.026 + zenith * 0.068 + horizon * 0.34;
      let b = 0.062 + zenith * 0.145 + horizon * 0.56;

      for (const l of lights) {
        const dot = dx * l.dx + dy * l.dy + dz * l.dz;
        if (dot > 0.4) {
          const d = 1 - dot;
          const intensity = Math.exp(-(d * d) / (l.spread * l.spread * 0.18));
          r += l.r * intensity;
          g += l.g * intensity;
          b += l.b * intensity;
        }
      }

      const idx = (y * w + x) * 4;
      data[idx] = r;
      data[idx + 1] = g;
      data[idx + 2] = b;
      data[idx + 3] = 1.0;
    }
  }

  textureCache.set(key, data, data.byteLength);
  return data;
}

/**
 * Encodes a Half-Float (Uint16Array) HDR studio equirectangular texture for
 * WebGL2 RGBA16F shader samplers.
 */
export function getHdrStudioHalfData(w = 256, h = 128): Uint16Array {
  const key = `hdr-studio-f16:${w}x${h}`;
  const cached = textureCache.get(key) as Uint16Array | undefined;
  if (cached) return cached;

  const f32 = getHdrStudioFloatData(w, h);
  const f16 = new Uint16Array(f32.length);
  for (let i = 0; i < f32.length; i++) {
    f16[i] = floatToHalf(f32[i]);
  }
  textureCache.set(key, f16, f16.byteLength);
  return f16;
}

/**
 * Probes WebGL2 / WebGL1 extensions safely before allocating floating-point
 * HDR render targets, falling back to UnsignedByteType when unsupported so
 * framebuffers never throw GL_FRAMEBUFFER_INCOMPLETE_ATTACHMENT.
 */
export function bestHdrTargetType(gl: THREE.WebGLRenderer): THREE.TextureDataType {
  try {
    const ctx = gl.getContext();
    if (!ctx) return THREE.UnsignedByteType;
    if (gl.capabilities.isWebGL2) {
      const floatColor = ctx.getExtension('EXT_color_buffer_half_float') ?? ctx.getExtension('EXT_color_buffer_float');
      return floatColor ? THREE.HalfFloatType : THREE.UnsignedByteType;
    }
    const halfExt = ctx.getExtension('EXT_color_buffer_half_float');
    const halfTex = ctx.getExtension('OES_texture_half_float');
    if (halfExt && halfTex) return THREE.HalfFloatType;
  } catch {
    /* ignore hardware probe errors */
  }
  return THREE.UnsignedByteType;
}

/**
 * Attaches standard WebGL context-loss prevention & automatic recovery handlers.
 * Calling preventDefault() on webglcontextlost lets the browser restore the GPU
 * context gracefully after driver resets or background tab reclamation.
 */
export function attachContextLossRecovery(
  gl: THREE.WebGLRenderer,
  onLost?: () => void,
  onRestored?: () => void,
): () => void {
  const el = gl.domElement;
  if (!el) return () => {};
  const handleLost = (e: Event) => {
    e.preventDefault();
    onLost?.();
  };
  const handleRestored = () => {
    onRestored?.();
  };
  el.addEventListener('webglcontextlost', handleLost, false);
  el.addEventListener('webglcontextrestored', handleRestored, false);
  return () => {
    el.removeEventListener('webglcontextlost', handleLost);
    el.removeEventListener('webglcontextrestored', handleRestored);
  };
}

/**
 * Generates and caches a tileable procedural anisotropic silicon + circuit
 * roughness/bump map for physically-based Three.js materials.
 */
export function createHdrCircuitMap(size = 256): THREE.DataTexture {
  const key = `circuit-raw:${size}`;
  let data = textureCache.get(key) as Uint8Array | undefined;
  if (!data) {
    data = new Uint8Array(size * size * 4);
    for (let y = 0; y < size; y++) {
      for (let x = 0; x < size; x++) {
        const idx = (y * size + x) * 4;
        const u = x / size;
        const v = y / size;
        const traceX = Math.abs(((u * 16) % 1) - 0.5) < 0.055 ? 1 : 0;
        const traceY = Math.abs(((v * 16) % 1) - 0.5) < 0.055 ? 1 : 0;
        const via = ((Math.floor(u * 16) + Math.floor(v * 16)) % 5 === 0 && traceX && traceY) ? 1 : 0;
        const micro = Math.sin(u * Math.PI * 64) * 0.5 + 0.5;
        const grain = Math.sin((x * 12.9898 + y * 78.233) * 0.37) * 0.5 + 0.5;
        const ridge = Math.min(255, Math.round((traceX * 0.55 + traceY * 0.45 + via * 0.35) * 185 + micro * 35 + grain * 24));
        data[idx] = ridge;
        data[idx + 1] = Math.min(255, Math.round(ridge * 0.88 + 20));
        data[idx + 2] = Math.min(255, Math.round(90 + (traceX || traceY ? 140 : 40)));
        data[idx + 3] = 255;
      }
    }
    textureCache.set(key, data, data.byteLength);
  }
  const tex = new THREE.DataTexture(data, size, size, THREE.RGBAFormat);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(3, 3);
  tex.needsUpdate = true;
  return tex;
}

/**
 * Custom Floating-Point Linear-HDR PMREM studio reflection rig + ACES Filmic
 * tone mapping + WebGL context-loss recovery shared across all R3F 3D canvases.
 */
export function RoomEnvRig({
  intensity = 0.78,
  exposure = 1.12,
}: {
  intensity?: number;
  exposure?: number;
}) {
  const scene = useThree((s) => s.scene);
  const gl = useThree((s) => s.gl);

  useEffect(() => {
    gl.toneMapping = THREE.ACESFilmicToneMapping;
    gl.toneMappingExposure = exposure;
    gl.outputColorSpace = THREE.SRGBColorSpace;

    let disposed = false;
    const pmrem = new THREE.PMREMGenerator(gl);
    let target: THREE.WebGLRenderTarget | null = null;
    let equirect: THREE.DataTexture | null = null;
    let room: RoomEnvironment | null = null;

    try {
      const floatEnv = getHdrStudioFloatData(512, 256);
      equirect = new THREE.DataTexture(floatEnv, 512, 256, THREE.RGBAFormat, THREE.FloatType);
      equirect.mapping = THREE.EquirectangularReflectionMapping;
      equirect.colorSpace = THREE.LinearSRGBColorSpace;
      equirect.minFilter = THREE.LinearFilter;
      equirect.magFilter = THREE.LinearFilter;
      equirect.needsUpdate = true;
      target = pmrem.fromEquirectangular(equirect);
    } catch {
      room = new RoomEnvironment();
      target = pmrem.fromScene(room, 0.04);
    }

    if (!disposed && target) {
      scene.environment = target.texture;
      scene.environmentIntensity = intensity;
    }

    const detachLoss = attachContextLossRecovery(gl, undefined, () => {
      if (disposed) return;
      gl.toneMapping = THREE.ACESFilmicToneMapping;
      gl.toneMappingExposure = exposure;
    });

    return () => {
      disposed = true;
      detachLoss();
      scene.environment = null;
      target?.texture.dispose();
      target?.dispose();
      equirect?.dispose();
      room?.dispose?.();
      pmrem.dispose();
    };
  }, [scene, gl, intensity, exposure]);

  return null;
}
