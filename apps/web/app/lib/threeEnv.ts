'use client';
import { useEffect } from 'react';
import { useThree } from '@react-three/fiber';
import * as THREE from 'three';
import { RoomEnvironment } from 'three/examples/jsm/environments/RoomEnvironment.js';
import { reportWebGLContextLoss, reportWebGLContextRestore } from './renderEngine';

/**
 * Probes WebGL2 / WebGL1 extensions safely before allocating render targets,
 * falling back to UnsignedByteType when half-float framebuffers are unsupported.
 */
export function safeRenderTargetType(gl: THREE.WebGLRenderer): THREE.TextureDataType {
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
 * Lightweight PMREM RoomEnvironment rig + WebGL context-loss recovery for R3F scenes.
 */
const pmremCache = new WeakMap<THREE.WebGLRenderer, THREE.WebGLRenderTarget>();

function getCachedRoomEnv(gl: THREE.WebGLRenderer): THREE.WebGLRenderTarget {
  const existing = pmremCache.get(gl);
  if (existing) return existing;
  const pmrem = new THREE.PMREMGenerator(gl);
  const room = new RoomEnvironment();
  const target = pmrem.fromScene(room, 0.04);
  room.dispose?.();
  pmrem.dispose();
  pmremCache.set(gl, target);
  return target;
}

export function RoomEnvRig({ intensity = 0.62 }: { intensity?: number }) {
  const scene = useThree((s) => s.scene);
  const gl = useThree((s) => s.gl);

  useEffect(() => {
    const target = getCachedRoomEnv(gl);
    scene.environment = target.texture;
    scene.environmentIntensity = intensity;
    const detachLoss = attachContextLossRecovery(
      gl,
      () => {
        const lost = pmremCache.get(gl);
        if (lost) {
          lost.texture.dispose();
          lost.dispose();
          pmremCache.delete(gl);
        }
        reportWebGLContextLoss();
      },
      () => {
        const rebuilt = getCachedRoomEnv(gl);
        scene.environment = rebuilt.texture;
        scene.environmentIntensity = intensity;
        reportWebGLContextRestore();
      },
    );

    return () => {
      detachLoss();
      scene.environment = null;
    };
  }, [scene, gl, intensity]);

  return null;
}
