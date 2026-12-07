'use client';
import { useEffect } from 'react';
import { useThree } from '@react-three/fiber';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';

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
 * Generates a tileable procedural anisotropic silicon + circuit roughness/bump
 * texture for physically-based Three.js materials without network asset fetches.
 */
export function createHdrCircuitMap(size = 256): THREE.DataTexture {
  const data = new Uint8Array(size * size * 4);
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const idx = (y * size + x) * 4;
      const u = x / size;
      const v = y / size;
      const traceX = Math.abs(((u * 16) % 1) - 0.5) < 0.06 ? 1 : 0;
      const traceY = Math.abs(((v * 16) % 1) - 0.5) < 0.06 ? 1 : 0;
      const micro = Math.sin(u * Math.PI * 64) * 0.5 + 0.5;
      const grain = Math.sin((x * 12.9898 + y * 78.233) * 0.37) * 0.5 + 0.5;
      const ridge = Math.min(255, Math.round((traceX * 0.55 + traceY * 0.45) * 190 + micro * 35 + grain * 24));
      data[idx] = ridge;
      data[idx + 1] = Math.min(255, Math.round(ridge * 0.88 + 20));
      data[idx + 2] = Math.min(255, Math.round(90 + (traceX || traceY ? 140 : 40)));
      data[idx + 3] = 255;
    }
  }
  const tex = new THREE.DataTexture(data, size, size, THREE.RGBAFormat);
  tex.wrapS = THREE.RepeatWrapping;
  tex.wrapT = THREE.RepeatWrapping;
  tex.repeat.set(3, 3);
  tex.needsUpdate = true;
  return tex;
}

/**
 * PMREM-baked HDR studio RoomEnvironment + ACES tone mapping + context-loss hook
 * shared across R3F 3D canvases so reflections, metallic clearcoats, and context
 * recovery behave consistently on every page.
 */
export function RoomEnvRig({
  intensity = 0.62,
  exposure = 1.08,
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
    const room = new RoomEnvironment();
    const target = pmrem.fromScene(room, 0.04);
    if (!disposed) {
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
      target.texture.dispose();
      target.dispose();
      room.dispose?.();
      pmrem.dispose();
    };
  }, [scene, gl, intensity, exposure]);

  return null;
}
