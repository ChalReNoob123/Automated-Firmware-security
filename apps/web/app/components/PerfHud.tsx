'use client';
import { memo, useEffect, useState } from 'react';
import { apiCache, canvasBakeCache } from '../lib/cacheMemory';
import { useFrameTelemetry } from '../lib/useFrameTelemetry';
import { useRenderEngine } from '../lib/renderEngine';
import {
  hydrationEngine,
  useHydrationSnapshot,
  type HydrationTierOverride,
} from '../lib/hydrationEngine';

export type PerfHudProps = {
  open: boolean;
  onClose: () => void;
};

function formatBytes(bytes: number): string {
  if (bytes >= 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  if (bytes >= 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${bytes} B`;
}

export const PerfHud = memo(function PerfHud({ open, onClose }: PerfHudProps) {
  const telemetry = useFrameTelemetry(open);
  const engine = useRenderEngine();
  const hydration = useHydrationSnapshot();
  const [flushNotice, setFlushNotice] = useState('');

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [open, onClose]);

  if (!open) return null;

  const pacingLabel =
    telemetry.fps >= 95
      ? '120HZ SMOOTH'
      : telemetry.fps >= 50
        ? '60HZ STEADY'
        : telemetry.fps > 0
          ? 'THROTTLED'
          : 'SAMPLING';
  const pacingColor =
    telemetry.fps >= 95 ? '#6ee7b7' : telemetry.fps >= 50 ? '#67e8f9' : '#fcd34d';

  const flushCaches = () => {
    apiCache.clear();
    canvasBakeCache.clear();
    setFlushNotice('UI caches flushed (API + Canvas bakes).');
    window.setTimeout(() => setFlushNotice(''), 2500);
  };

  return (
    <section
      className="sf-perf-hud sf-glass"
      role="dialog"
      aria-modal="false"
      aria-label="120 FPS and Memory Telemetry HUD"
    >
      <div className="sf-perf-hud-head">
        <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <span className="sf-signal-dot" aria-hidden="true" />
          <strong style={{ fontSize: 12, letterSpacing: '0.06em', color: '#f8fafc' }}>
            120 FPS · MEM HUD
          </strong>
        </div>
        <span
          style={{
            fontSize: 10,
            fontFamily: 'var(--font-mono), monospace',
            color: pacingColor,
            border: `1px solid ${pacingColor}55`,
            borderRadius: 999,
            padding: '2px 7px',
          }}
        >
          {pacingLabel}
        </span>
        <button
          type="button"
          className="sf-perf-hud-close"
          onClick={onClose}
          aria-label="Close Performance HUD"
        >
          ✕
        </button>
      </div>

      <div className="sf-perf-hud-grid" role="status" aria-live="polite">
        <div className="sf-perf-metric">
          <span className="sf-perf-label">LIVE FPS</span>
          <b className="sf-perf-val" style={{ color: pacingColor }}>
            {telemetry.fps}
          </b>
        </div>
        <div className="sf-perf-metric">
          <span className="sf-perf-label">FRAME P50 / P95</span>
          <b className="sf-perf-val">
            {telemetry.frameTimeMs.p50.toFixed(1)} / {telemetry.frameTimeMs.p95.toFixed(1)} ms
          </b>
        </div>
        <div className="sf-perf-metric">
          <span className="sf-perf-label">DROPPED FRAMES</span>
          <b className="sf-perf-val">{telemetry.droppedFrames}</b>
        </div>
        <div className="sf-perf-metric">
          <span className="sf-perf-label">JS HEAP</span>
          <b className="sf-perf-val">
            {telemetry.heapUsedMb !== null
              ? `${telemetry.heapUsedMb} / ${telemetry.heapLimitMb ?? '?'} MB`
              : 'Browser N/A'}
          </b>
        </div>
      </div>

      <div className="sf-perf-caches">
        {telemetry.cacheStats.map((c) => (
          <div key={c.name} className="sf-perf-cache-row">
            <span>{c.name}</span>
            <span>
              {c.entries}/{c.maxEntries} · {formatBytes(c.bytesUsed)} · {Math.round(c.hitRate * 100)}% hit
            </span>
          </div>
        ))}
      </div>

      <div
        role="status"
        aria-label="Adaptive render engine status"
        style={{
          marginTop: 8,
          padding: '7px 10px',
          borderRadius: 8,
          border: '1px solid rgba(51,65,85,0.6)',
          background: 'rgba(2,6,23,0.55)',
          fontSize: 10.5,
          fontFamily: 'var(--font-mono), monospace',
          color: '#cbd5e1',
          display: 'flex',
          flexWrap: 'wrap',
          gap: '4px 12px',
          alignItems: 'center',
        }}
      >
        <span style={{ color: engine.health === 'optimal' ? '#6ee7b7' : engine.health === 'degraded' ? '#fcd34d' : '#fca5a5' }}>
          {engine.activeBackend.toUpperCase()} · {engine.health.toUpperCase()}
        </span>
        <span>FX L{engine.degradeLevel}/3</span>
        <span>target {engine.targetFrameMs}ms</span>
        <span>ema {engine.emaFrameMs}ms</span>
        {engine.softwareRasterizer && <span style={{ color: '#fcd34d' }}>SOFTWARE RASTER</span>}
        {engine.contextLosses > 0 && <span style={{ color: '#fca5a5' }}>ctx losses {engine.contextLosses}</span>}
        <span style={{ opacity: 0.7, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', maxWidth: '100%' }}>
          {engine.rendererLabel}
        </span>
      </div>

      <div
        role="status"
        aria-label="Dynamic hydration engine status"
        style={{
          marginTop: 8,
          padding: '7px 10px',
          borderRadius: 8,
          border: '1px solid rgba(56,189,248,0.28)',
          background: 'rgba(2,6,23,0.55)',
          fontSize: 10.5,
          fontFamily: 'var(--font-mono), monospace',
          color: '#cbd5e1',
          display: 'flex',
          flexDirection: 'column',
          gap: 6,
        }}
      >
        <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px 10px', alignItems: 'center' }}>
          <span style={{ color: '#38bdf8', fontWeight: 700 }}>
            HYDRATION · {hydration.tier.toUpperCase()} ({hydration.grade} {hydration.score})
          </span>
          <span>{hydration.phase}</span>
          <span>{hydration.hydratedElements}/{hydration.totalElements} el</span>
          <span>{hydration.elapsedMs}ms</span>
          <span>CLS {hydration.clsScore.toFixed(3)}</span>
          {hydration.inpMs !== null && <span>INP {hydration.inpMs}ms</span>}
          <span>LT {hydration.longTasks}</span>
          <span>warm {hydration.warmRoutesCount}</span>
        </div>
        <div style={{ display: 'flex', gap: 4 }}>
          {(['auto', 'ultra', 'balanced', 'saver'] as HydrationTierOverride[]).map((mode) => (
            <button
              key={mode}
              type="button"
              className={hydration.tierOverride === mode ? 'sf-hydration-tier-btn active' : 'sf-hydration-tier-btn'}
              onClick={() => hydrationEngine.setTierOverride(mode)}
            >
              {mode.toUpperCase()}
            </button>
          ))}
        </div>
      </div>

      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8, marginTop: 8 }}>
        <button
          type="button"
          className="sf-btn"
          onClick={flushCaches}
          style={{ padding: '6px 11px', fontSize: 11.5, minHeight: 32 }}
        >
          Flush UI Cache
        </button>
        {flushNotice && (
          <span role="status" style={{ fontSize: 11, color: '#6ee7b7' }}>
            {flushNotice}
          </span>
        )}
      </div>
    </section>
  );
});

export default PerfHud;
