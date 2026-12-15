'use client';

// SF://AUDIO — Studio-grade tactile acoustic synthesis via Web Audio API.
// Zero external audio payloads: every micro-tick, harmonic chime, transition
// sweep, and subtle console resonance is synthesized softly through a warm
// lowpass-filtered compressor bus. Strict hydration & gesture safety:
//  - Default-ON (`audioPreferred()` returns true in browser) armed quietly on
//    the user's first pointer or keyboard gesture (`armFromPreference()`).
//  - Muted automatically when the tab is hidden (`document.hidden`).
//  - Zero React DOM mutation.

type Engine = {
  ac: AudioContext;
  master: GainNode;
  ambientGain: GainNode | null;
  pingTimer: number | null;
  noiseBuf: AudioBuffer | null;
};

let engine: Engine | null = null;
let enabled = false;
let visBound = false;
const subs = new Set<(on: boolean) => void>();

const notify = () => subs.forEach((fn) => fn(enabled));

export function isAudioOn(): boolean {
  return enabled;
}

export function subscribeAudio(fn: (on: boolean) => void): () => void {
  subs.add(fn);
  return () => subs.delete(fn);
}

export function audioPreferred(): boolean {
  return typeof window !== 'undefined';
}

/* ---------------------------- synthesis helpers ---------------------------- */

function getSharedNoiseBuffer(ac: AudioContext): AudioBuffer {
  if (engine?.noiseBuf) return engine.noiseBuf;
  const buf = ac.createBuffer(1, Math.floor(ac.sampleRate * 0.36), ac.sampleRate);
  const data = buf.getChannelData(0);
  for (let i = 0; i < data.length; i++) data[i] = Math.random() * 2 - 1;
  if (engine) engine.noiseBuf = buf;
  return buf;
}

// Warm acoustic micro-tick: soft bandpass-filtered sine/triangle pulse (no harsh square buzz)
function blip(freq = 820, rise = 1180, dur = 0.032, vol = 0.018) {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const osc = ac.createOscillator();
  const g = ac.createGain();
  const f = ac.createBiquadFilter();
  f.type = 'lowpass';
  f.frequency.value = Math.max(1400, rise * 1.4);
  f.Q.value = 0.7;
  osc.type = 'sine';
  osc.frequency.setValueAtTime(freq, t);
  osc.frequency.exponentialRampToValueAtTime(Math.max(80, rise), t + dur);
  g.gain.setValueAtTime(0, t);
  g.gain.linearRampToValueAtTime(vol, t + 0.004);
  g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
  osc.connect(f).connect(g).connect(master);
  osc.start(t);
  osc.stop(t + dur + 0.02);
}

// Crisp glassy tactile click: D5 fundamental + soft octave shimmer
function confirmChirp() {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const freqs: [number, OscillatorType, number, number][] = [
    [587.33, 'triangle', 0.038, 0.02],
    [1174.66, 'sine', 0.048, 0.01],
  ];
  for (const [f, type, dur, vol] of freqs) {
    const osc = ac.createOscillator();
    const g = ac.createGain();
    osc.type = type;
    osc.frequency.setValueAtTime(f, t);
    g.gain.setValueAtTime(0, t);
    g.gain.linearRampToValueAtTime(vol, t + 0.004);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dur);
    osc.connect(g).connect(master);
    osc.start(t);
    osc.stop(t + dur + 0.02);
  }
}

// Smooth silk air sweep for route transitions
function whoosh() {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const src = ac.createBufferSource();
  src.buffer = getSharedNoiseBuffer(ac);
  const bp = ac.createBiquadFilter();
  bp.type = 'bandpass';
  bp.Q.value = 1.4;
  bp.frequency.setValueAtTime(280, t);
  bp.frequency.exponentialRampToValueAtTime(1600, t + 0.14);
  bp.frequency.exponentialRampToValueAtTime(340, t + 0.32);
  const g = ac.createGain();
  g.gain.setValueAtTime(0, t);
  g.gain.linearRampToValueAtTime(0.055, t + 0.07);
  g.gain.exponentialRampToValueAtTime(0.0001, t + 0.34);
  src.connect(bp).connect(g).connect(master);
  src.start(t);
  src.stop(t + 0.38);
}

// Subtle crystalline harmonic resonance cue
function ping(vol = 0.011) {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const osc = ac.createOscillator();
  const g = ac.createGain();
  const delay = ac.createDelay(1);
  const fb = ac.createGain();
  osc.type = 'sine';
  osc.frequency.setValueAtTime(987.77, t);
  osc.frequency.exponentialRampToValueAtTime(739.99, t + 0.45);
  g.gain.setValueAtTime(0, t);
  g.gain.linearRampToValueAtTime(vol, t + 0.015);
  g.gain.exponentialRampToValueAtTime(0.0001, t + 0.9);
  delay.delayTime.value = 0.28;
  fb.gain.value = 0.25;
  osc.connect(g);
  g.connect(master);
  g.connect(delay);
  delay.connect(fb).connect(delay);
  delay.connect(master);
  osc.start(t);
  osc.stop(t + 1.0);
}

export function sfxPing(vol = 0.016): void {
  ping(vol);
}

export function sfxBlip(freq = 820, rise = 1180, dur = 0.032, vol = 0.018): void {
  blip(freq, rise, dur, vol);
}

// Soft low-end pulse for major transitions / story act cuts
export function sfxImpact(): void {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const osc = ac.createOscillator();
  const g = ac.createGain();
  osc.type = 'sine';
  osc.frequency.setValueAtTime(145, t);
  osc.frequency.exponentialRampToValueAtTime(46, t + 0.24);
  g.gain.setValueAtTime(0, t);
  g.gain.linearRampToValueAtTime(0.04, t + 0.008);
  g.gain.exponentialRampToValueAtTime(0.0001, t + 0.28);
  osc.connect(g).connect(master);
  osc.start(t);
  osc.stop(t + 0.32);
}

/* --------------------- Studio Action Acoustic Vocabulary --------------------- */

export function sfxSelect(): void {
  if (!engine || document.hidden) return;
  blip(698.46, 987.77, 0.03, 0.016);
}

export function sfxComplete(): void {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  // Warm major-7th crystal chord (C5 - E5 - G5 - B5)
  const chord = [523.25, 659.25, 783.99, 987.77];
  chord.forEach((freq, idx) => {
    const t = ac.currentTime + idx * 0.05;
    const osc = ac.createOscillator();
    const g = ac.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(freq, t);
    g.gain.setValueAtTime(0, t);
    g.gain.linearRampToValueAtTime(0.024, t + 0.012);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.26);
    osc.connect(g).connect(master);
    osc.start(t);
    osc.stop(t + 0.28);
  });
}

export function sfxGrant(): void {
  if (!engine || document.hidden) return;
  blip(587.33, 783.99, 0.04, 0.02);
  window.setTimeout(() => blip(783.99, 1046.5, 0.045, 0.022), 65);
  window.setTimeout(() => blip(1046.5, 1318.5, 0.06, 0.024), 135);
}

export function sfxShift(up = true): void {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const notes: [number, number][] = up
    ? [
        [523.25, 0],
        [783.99, 0.075],
      ]
    : [
        [783.99, 0],
        [523.25, 0.075],
      ];
  for (const [freq, dt] of notes) {
    const osc = ac.createOscillator();
    const g = ac.createGain();
    osc.type = 'sine';
    osc.frequency.setValueAtTime(freq, t + dt);
    g.gain.setValueAtTime(0, t + dt);
    g.gain.linearRampToValueAtTime(0.024, t + dt + 0.008);
    g.gain.exponentialRampToValueAtTime(0.0001, t + dt + 0.13);
    osc.connect(g).connect(master);
    osc.start(t + dt);
    osc.stop(t + dt + 0.15);
  }
}

export function sfxDeny(): void {
  if (!engine || document.hidden) return;
  const { ac, master } = engine;
  const hit = (dt: number, f0: number, f1: number, vol: number) => {
    const t = ac.currentTime + dt;
    const osc = ac.createOscillator();
    const g = ac.createGain();
    const lp = ac.createBiquadFilter();
    lp.type = 'lowpass';
    lp.frequency.value = 340;
    osc.type = 'triangle';
    osc.frequency.setValueAtTime(f0, t);
    osc.frequency.exponentialRampToValueAtTime(f1, t + 0.12);
    g.gain.setValueAtTime(0, t);
    g.gain.linearRampToValueAtTime(vol, t + 0.01);
    g.gain.exponentialRampToValueAtTime(0.0001, t + 0.14);
    osc.connect(lp).connect(g).connect(master);
    osc.start(t);
    osc.stop(t + 0.16);
  };
  hit(0, 196, 130, 0.032);
  hit(0.11, 164, 110, 0.022);
}

// Gentle warm studio harmonic chord on explicit activation (no intrusive TTS voice)
function boot() {
  if (!engine) return;
  sfxComplete();
}

/* ------------------------------ ambient atmosphere ------------------------------ */

function startAmbient() {
  if (!engine || engine.ambientGain) return;
  const { ac, master } = engine;
  const t = ac.currentTime;
  const g = ac.createGain();
  const lp = ac.createBiquadFilter();
  lp.type = 'lowpass';
  lp.frequency.value = 160;
  lp.Q.value = 0.6;

  // Warm breathing fifth pad (A1 + E2 sine harmonics — zero harsh sawtooth buzz)
  const o1 = ac.createOscillator();
  o1.type = 'sine';
  o1.frequency.value = 55;
  const o2 = ac.createOscillator();
  o2.type = 'sine';
  o2.frequency.value = 82.41;
  const o2g = ac.createGain();
  o2g.gain.value = 0.35;

  o1.connect(lp);
  o2.connect(o2g).connect(lp);
  lp.connect(g).connect(master);
  g.gain.setValueAtTime(0, t);
  g.gain.linearRampToValueAtTime(0.008, t + 2.4);
  o1.start(t);
  o2.start(t);

  engine.ambientGain = g;
  engine.pingTimer = window.setInterval(() => ping(0.009), 18000);
  const stopAll = () => {
    try {
      o1.stop();
      o2.stop();
    } catch {
      /* already stopped */
    }
  };
  (g as GainNode & { __stopAll?: () => void }).__stopAll = stopAll;
}

function stopAmbient() {
  if (!engine?.ambientGain) return;
  const g = engine.ambientGain;
  const t = engine.ac.currentTime;
  g.gain.cancelScheduledValues(t);
  g.gain.setValueAtTime(g.gain.value, t);
  g.gain.linearRampToValueAtTime(0, t + 0.45);
  const stopAll = (g as GainNode & { __stopAll?: () => void }).__stopAll;
  window.setTimeout(() => stopAll?.(), 500);
  if (engine.pingTimer != null) {
    window.clearInterval(engine.pingTimer);
    engine.pingTimer = null;
  }
  engine.ambientGain = null;
}

/* ------------------------------ enable / disable ------------------------------ */

let uiHandlers: (() => void) | null = null;

export function enableAudio(resume = false): void {
  try {
    if (!engine) {
      const ac = new AudioContext();
      const master = ac.createGain();
      master.gain.value = 0.55;
      const comp = ac.createDynamicsCompressor();
      comp.threshold.value = -20;
      comp.ratio.value = 4;
      master.connect(comp).connect(ac.destination);
      engine = { ac, master, ambientGain: null, pingTimer: null, noiseBuf: null };
    }
    if (!visBound) {
      visBound = true;
      document.addEventListener('visibilitychange', () => {
        if (!engine) return;
        if (document.hidden) void engine.ac.suspend();
        else if (enabled) void engine.ac.resume();
      });
    }
    if (!document.hidden) void engine.ac.resume();
    if (enabled) return;
    enabled = true;
    try {
      localStorage.setItem('sf_audio', '1');
    } catch {
      /* private mode */
    }
    startAmbient();
    if (!resume) boot();
    else confirmChirp();

    if (!uiHandlers) {
      let lastHover: Element | null = null;
      let lastHoverAt = 0;
      const over = (e: PointerEvent) => {
        const el = (e.target as Element | null)?.closest?.('a, button');
        if (!el || el === lastHover) return;
        lastHover = el;
        const now = performance.now();
        if (now - lastHoverAt < 85) return;
        lastHoverAt = now;
        blip(1180, 1480, 0.018, 0.01);
      };
      const out = (e: PointerEvent) => {
        if ((e.target as Element | null)?.closest?.('a, button') === lastHover) lastHover = null;
      };
      const down = () => confirmChirp();
      const transit = () => whoosh();
      document.addEventListener('pointerover', over, { passive: true });
      document.addEventListener('pointerout', out, { passive: true });
      document.addEventListener('pointerdown', down, { passive: true });
      window.addEventListener('sf:transit', transit);
      uiHandlers = () => {
        document.removeEventListener('pointerover', over);
        document.removeEventListener('pointerout', out);
        document.removeEventListener('pointerdown', down);
        window.removeEventListener('sf:transit', transit);
        lastHover = null;
      };
    }
    notify();
  } catch {
    /* AudioContext unavailable */
  }
}

export function disableAudio(): void {
  if (!engine) {
    enabled = false;
    try {
      localStorage.removeItem('sf_audio');
    } catch {
      /* ignore */
    }
    notify();
    return;
  }
  enabled = false;
  try {
    localStorage.setItem('sf_audio', '0');
  } catch {
    /* ignore */
  }
  stopAmbient();
  uiHandlers?.();
  uiHandlers = null;
  void engine.ac.suspend();
  notify();
}

export function armFromPreference(): void {
  if (enabled || !audioPreferred() || engine) return;
  const once = () => {
    document.removeEventListener('pointerdown', once, true);
    document.removeEventListener('keydown', once, true);
    if (!enabled && audioPreferred()) enableAudio(true);
  };
  document.addEventListener('pointerdown', once, true);
  document.addEventListener('keydown', once, true);
}
