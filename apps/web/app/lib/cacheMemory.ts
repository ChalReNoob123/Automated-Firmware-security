/**
 * SentinelForge Multi-Tier Cache Memory Engine.
 *
 * Provides bounded O(1) LRU eviction with TTL, memory-byte budgeting,
 * in-flight async request deduplication, prefix invalidation, and automatic
 * resource disposal hooks for GPU textures / offscreen canvas bakes.
 */

export type CacheEntry<V> = {
  value: V;
  bytes: number;
  expiresAt: number;
  storedAt: number;
};

export type CacheStats = {
  name: string;
  entries: number;
  bytesUsed: number;
  maxEntries: number;
  maxBytes: number;
  hits: number;
  misses: number;
  evictions: number;
  hitRate: number;
};

export type MemoryLRUOptions<V> = {
  name: string;
  maxEntries: number;
  maxBytes: number;
  defaultTtlMs: number;
  onEvict?: (key: string, value: V) => void;
};

export class MemoryLRU<V = unknown> {
  private readonly store = new Map<string, CacheEntry<V>>();
  private readonly name: string;
  private readonly maxEntries: number;
  private readonly maxBytes: number;
  private readonly defaultTtlMs: number;
  private readonly onEvict?: (key: string, value: V) => void;

  private bytesUsed = 0;
  private hits = 0;
  private misses = 0;
  private evictions = 0;

  constructor(opts: MemoryLRUOptions<V>) {
    this.name = opts.name;
    this.maxEntries = Math.max(1, opts.maxEntries);
    this.maxBytes = Math.max(1024, opts.maxBytes);
    this.defaultTtlMs = Math.max(500, opts.defaultTtlMs);
    this.onEvict = opts.onEvict;
  }

  get(key: string): V | undefined {
    const entry = this.store.get(key);
    if (!entry) {
      this.misses += 1;
      return undefined;
    }
    if (Date.now() > entry.expiresAt) {
      this.delete(key);
      this.misses += 1;
      return undefined;
    }
    // Refresh recency in O(1) via Map delete + set
    this.store.delete(key);
    this.store.set(key, entry);
    this.hits += 1;
    return entry.value;
  }

  peekEntry(key: string): CacheEntry<V> | undefined {
    const entry = this.store.get(key);
    if (!entry) return undefined;
    if (Date.now() > entry.expiresAt) {
      this.delete(key);
      return undefined;
    }
    return entry;
  }

  set(key: string, value: V, bytes = 256, ttlMs = this.defaultTtlMs): void {
    const safeBytes = Math.max(1, Math.round(bytes));
    if (safeBytes > this.maxBytes) {
      // Single item exceeds pool cap; skip retention without thrashing existing pool
      return;
    }
    if (this.store.has(key)) {
      this.delete(key);
    }
    const now = Date.now();
    this.store.set(key, {
      value,
      bytes: safeBytes,
      storedAt: now,
      expiresAt: now + Math.max(250, ttlMs),
    });
    this.bytesUsed += safeBytes;
    this.enforceBudget();
  }

  delete(key: string): boolean {
    const entry = this.store.get(key);
    if (!entry) return false;
    this.store.delete(key);
    this.bytesUsed = Math.max(0, this.bytesUsed - entry.bytes);
    try {
      this.onEvict?.(key, entry.value);
    } catch {
      /* disposal hooks must never throw */
    }
    return true;
  }

  invalidatePrefix(prefix: string): number {
    let removed = 0;
    for (const key of Array.from(this.store.keys())) {
      if (key.startsWith(prefix)) {
        if (this.delete(key)) removed += 1;
      }
    }
    return removed;
  }

  clear(): void {
    for (const key of Array.from(this.store.keys())) {
      this.delete(key);
    }
    this.bytesUsed = 0;
  }

  getStats(): CacheStats {
    const total = this.hits + this.misses;
    return {
      name: this.name,
      entries: this.store.size,
      bytesUsed: this.bytesUsed,
      maxEntries: this.maxEntries,
      maxBytes: this.maxBytes,
      hits: this.hits,
      misses: this.misses,
      evictions: this.evictions,
      hitRate: total === 0 ? 0 : Math.round((this.hits / total) * 1000) / 1000,
    };
  }

  private enforceBudget(): void {
    while (this.store.size > this.maxEntries || this.bytesUsed > this.maxBytes) {
      const oldestKey = this.store.keys().next().value as string | undefined;
      if (!oldestKey) break;
      this.evictions += 1;
      this.delete(oldestKey);
    }
  }
}

export type CachedHttpPayload = {
  status: number;
  statusText: string;
  contentType: string;
  body: string;
};

// Tier-1 API GET response cache (memory-only, automatically purged on logout/401)
export const apiCache = new MemoryLRU<CachedHttpPayload>({
  name: 'api',
  maxEntries: 128,
  maxBytes: 4 * 1024 * 1024,
  defaultTtlMs: 25_000,
});

// Tier-2 Procedural Linear-HDR Float32 / WebGL Texture & PMREM Environment cache
export const textureCache = new MemoryLRU<unknown>({
  name: 'hdr-textures',
  maxEntries: 40,
  maxBytes: 24 * 1024 * 1024,
  defaultTtlMs: 10 * 60_000,
});

// Tier-3 Offscreen 2D Canvas & Aura Sprite cache (reused across navigations)
export const canvasBakeCache = new MemoryLRU<unknown>({
  name: 'canvas-bakes',
  maxEntries: 36,
  maxBytes: 32 * 1024 * 1024,
  defaultTtlMs: 10 * 60_000,
});

const inflightRequests = new Map<string, Promise<unknown>>();

/**
 * Coalesces concurrent identical async calls into a single shared promise so
 * simultaneous components mounting together do not duplicate network or GPU work.
 */
export function dedupeInflight<T>(key: string, factory: () => Promise<T>): Promise<T> {
  const active = inflightRequests.get(key) as Promise<T> | undefined;
  if (active) return active;
  const work = factory().finally(() => {
    if (inflightRequests.get(key) === work) {
      inflightRequests.delete(key);
    }
  });
  inflightRequests.set(key, work);
  return work;
}

export function getAllCacheStats(): CacheStats[] {
  return [apiCache.getStats(), textureCache.getStats(), canvasBakeCache.getStats()];
}
