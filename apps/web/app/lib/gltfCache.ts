'use client';
import type * as THREE from 'three';
import { GLTFLoader, type GLTF } from 'three/examples/jsm/loaders/GLTFLoader.js';

// Shared singleton GLTFLoader + inflight promise deduplication cache.
// Every .glb model is fetched and parsed at most once per tab; consumers clone
// the scene graph while sharing underlying GPU BufferGeometry & Material refs.

let loaderInstance: GLTFLoader | null = null;
const gltfPromiseCache = new Map<string, Promise<GLTF>>();

function getLoader(): GLTFLoader {
  if (!loaderInstance) {
    loaderInstance = new GLTFLoader();
  }
  return loaderInstance;
}

export function loadCachedGltf(url: string): Promise<GLTF> {
  const existing = gltfPromiseCache.get(url);
  if (existing) return existing;

  const work = new Promise<GLTF>((resolve, reject) => {
    getLoader().load(
      url,
      (gltf) => resolve(gltf),
      undefined,
      (err) => {
        gltfPromiseCache.delete(url);
        reject(err instanceof Error ? err : new Error(`Failed to load ${url}`));
      },
    );
  });

  gltfPromiseCache.set(url, work);
  return work;
}

/**
 * Clones a cached glTF scene graph cleanly for an independent instance while
 * keeping GPU geometries & materials shared (zero duplicate VRAM uploads).
 */
export function cloneGltfScene(gltf: GLTF): THREE.Group {
  return gltf.scene.clone(true);
}
