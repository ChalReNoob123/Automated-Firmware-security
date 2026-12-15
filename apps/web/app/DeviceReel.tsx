'use client';
import { useEffect, useRef, useState } from 'react';
import ArtPanel from './ArtPanel';
import { Tilt } from './motionKit';

// Cinematic device reel — behaves like a monitoring video wall: slides
// crossfade with a slow Ken Burns drift, a progress rail tracks the loop, and
// the whole stage sits on a pointer-tracked 3D tilt with true depth (HUD,
// brackets and rail float at translateZ above the clipped glass).
//
// Photographic plates are AUTO-DETECTED from apps/web/public/devices/
// (reel-1/2/3.{jpg,png,webp}) and lead the reel automatically alongside the
// procedural panels. Reduced motion: static first slide, no loop, no sweep.

type Slide =
  | { kind: 'photo'; src: string; eyebrow: string; title: string; sub: string }
  | { kind: 'art'; variant: 'device' | 'holo' | 'circuit' | 'gridwave' | 'fluid'; eyebrow: string; title: string; sub: string };

const PHOTO_CANDIDATES = [
  '/devices/reel-1',
  '/devices/reel-2',
  '/devices/reel-3',
  '/devices/reel-4',
  '/devices/reel-5',
  '/devices/reel-6',
];
const PHOTO_META = [
  ['HARDWARE INTAKE', 'Real fleet hardware, staged for acquisition', 'Photographic plates drop into public/devices and are picked up automatically — no code change.'],
  ['DEVICE FARM', 'DUT bench, isolated per run', 'Every device boots inside a logged, attestation-gated acquisition window.'],
  ['RADIO LAB', 'USB · BLE · Zigbee · Z-Wave harnesses', 'Radio surfaces are probed read-only until an authorization is on file.'],
  ['ECU FAULT INJECTION', 'Automotive CAN-bus & BGA optical glitch rig', 'Laser fault timing and voltage crowbar traces mapped across protected bootloaders.'],
  ['EDGE TPM ENCLAVE', 'Autonomous compute SoC & sapphire vault', 'Hardware Root-of-Trust registers and kernel RWX bounds audited in isolated enclaves.'],
  ['FIDO2 + SPI BENCH', 'Zero-trust key dock & UEFI flash programmer', 'Measured boot hashes and signed attestation envelopes verified prior to deployment.'],
] as const;

const ART_SLIDES: Slide[] = [
  { kind: 'art', variant: 'device', eyebrow: 'DIGITAL TWIN · HUB', title: 'Smart hub, rendered by math', sub: 'LED-ring sweep, port cluster, antenna — drawn at native resolution, never a JPEG.' },
  { kind: 'art', variant: 'holo', eyebrow: 'WIREFRAME TWIN', title: 'The twin, orbit-scanned', sub: 'Orbiting particles and a scan sweep boot the twin in this light.' },
  { kind: 'art', variant: 'circuit', eyebrow: 'MACRO FIRMWARE', title: 'PCB macro, signals alive', sub: 'Seeded topology with pulses riding the real recorded traces.' },
  { kind: 'art', variant: 'gridwave', eyebrow: 'DEPTH GRID', title: 'Perspective horizon, endless', sub: 'A scrolling depth grid carries the eye to the acquisition floor.' },
  { kind: 'art', variant: 'fluid', eyebrow: 'LIVE FLUID', title: 'Aurora, simulated in real time', sub: 'A Navier–Stokes-style field painted at native resolution, never a video.' },
];

type ReelTx = 'anamorphic' | 'iris' | 'prism';
const TX_MODES: readonly ReelTx[] = ['anamorphic', 'iris', 'prism'];
const TX_NAME: Record<ReelTx, string> = {
  anamorphic: 'ANAMORPHIC',
  iris: '3D IRIS',
  prism: 'PRISM 4K',
};

const HOLD = 7000; // ms per slide

export default function DeviceReel() {
  const [slides, setSlides] = useState<Slide[]>(ART_SLIDES);
  const [idx, setIdx] = useState(0);
  const [static_, setStatic] = useState(false);
  const [txPulse, setTxPulse] = useState(0);
  const timer = useRef(0);

  useEffect(() => {
    setStatic(window.matchMedia('(prefers-reduced-motion: reduce)').matches);
  }, []);

  // discover photographic plates once per mount: ONE clean request to the
  // /api/reel-photos route handler (round-16a: the old HEAD-probe loop logged
  // six expected-but-noisy 404s per page load). HEAD probing remains only as a
  // fallback if the handler itself is unavailable.
  useEffect(() => {
    let live = true;
    void (async () => {
      let found: Slide[] = [];
      let handlerOk = false;
      try {
        const r = await fetch('/api/reel-photos');
        if (r.ok) {
          // NOTE: an empty photos list is a VALID answer (no plates dropped
          // yet) — only a failed/!ok request falls back to probing.
          handlerOk = true;
          const { photos } = (await r.json()) as { photos: string[] };
          found = photos.map((src) => {
            const i = Math.max(0, Number(/reel-(\d+)/.exec(src)?.[1] ?? 1) - 1);
            const [eyebrow, title, sub] = PHOTO_META[i] ?? PHOTO_META[0];
            return { kind: 'photo', src, eyebrow, title, sub } as Slide;
          });
        }
      } catch {
        /* handler unavailable — fall back to probing below */
      }
      if (!handlerOk) {
        const exts = ['.jpg', '.png', '.webp'];
        const checks = await Promise.all(
          PHOTO_CANDIDATES.map(async (base, i) => {
            for (const ext of exts) {
              try {
                const r = await fetch(base + ext, { method: 'HEAD', signal: AbortSignal.timeout(3500) });
                if (r.ok) {
                  const [eyebrow, title, sub] = PHOTO_META[i];
                  return { kind: 'photo', src: base + ext, eyebrow, title, sub } as Slide;
                }
              } catch {
                // offline probe failure → treat as absent
              }
            }
            return null;
          }),
        );
        for (const s of checks) if (s) found.push(s);
      }
      if (live && found.length) setSlides([...found, ...ART_SLIDES]);
    })();
    return () => {
      live = false;
    };
  }, []);

  // Continuous autonomous auto-tour across hardware plates & 3D procedural panels
  useEffect(() => {
    if (static_ || slides.length < 2) return;
    const start = () => {
      if (document.visibilityState !== 'visible' || timer.current) return;
      timer.current = window.setInterval(() => {
        setIdx((i) => (i + 1) % slides.length);
        setTxPulse((p) => p + 1);
      }, HOLD);
    };
    const stop = () => {
      if (timer.current) {
        clearInterval(timer.current);
        timer.current = 0;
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
  }, [static_, slides.length]);

  const txMode = TX_MODES[idx % TX_MODES.length];
  const cur = slides[Math.min(idx, slides.length - 1)];
  // mount only the current slide and the upcoming next slide — avoids 3 concurrent animated canvases
  const keep = (i: number) => {
    const d = (i - idx + slides.length) % slides.length;
    return d === 0 || d === 1;
  };

  return (
    <div className="sf-reel-wrap">
      <Tilt max={4} glare={false} className="sf-reel-tilt">
        <div className="sf-reel-stage" role="img" aria-label={`Device reel: ${cur.title}`}>
          <div className={`sf-reel sf-reel--tx-${txMode}`}>
            {slides.map((s, i) =>
              keep(i) ? (
                <div key={s.kind === 'photo' ? s.src : s.variant} className={`sf-reel-slide${i === idx ? ' on' : ''}`} aria-hidden={i !== idx}>
                  {s.kind === 'photo' ? (
                    <>
                      {/* eslint-disable-next-line @next/next/no-img-element */}
                      <img src={s.src} alt="" className="sf-reel-img" decoding="async" loading={i === 0 ? 'eager' : 'lazy'} draggable={false} />
                      <div className="sf-reel-scrim" aria-hidden />
                      <div className="sf-reel-photo-caption">
                        <div className="sf-caption-eyebrow">{s.eyebrow}</div>
                        <div className="sf-caption-title">{s.title}</div>
                        <div className="sf-caption-sub">{s.sub}</div>
                      </div>
                    </>
                  ) : (
                    <ArtPanel variant={s.variant} height={0} kenburns={s.variant === 'circuit' || s.variant === 'device'}>
                      <div className="sf-caption-eyebrow">{s.eyebrow}</div>
                      <div className="sf-caption-title">{s.title}</div>
                      <div className="sf-caption-sub">{s.sub}</div>
                    </ArtPanel>
                  )}
                </div>
              ) : null,
            )}
            <div className="sf-reel-scan" aria-hidden />
            {!static_ && txPulse > 0 && (
              <div
                key={`reel-flare-${txPulse}`}
                className={`sf-4k-transition-flare sf-4k-transition-flare--${txMode}`}
                aria-hidden
              />
            )}
          </div>
          {/* Passive HUD chrome floats in 3D above the glass — zero user controls */}
          <div className="sf-reel-hud" aria-hidden>
            <div>SF://4K UHD · AUTO-TOUR · {TX_NAME[txMode]}</div>
            <div>
              {String(Math.min(idx, slides.length - 1) + 1).padStart(2, '0')} / {String(slides.length).padStart(2, '0')} · LIVE 60FPS
            </div>
          </div>
          <div className="sf-reel-brackets" aria-hidden />
          <div className="sf-reel-rail" aria-hidden>
            {slides.map((s, i) => (
              <span key={s.kind === 'photo' ? s.src : s.variant} className={`sf-reel-seg${i === idx ? ' on' : ''}`} />
            ))}
          </div>
        </div>
      </Tilt>
    </div>
  );
}
