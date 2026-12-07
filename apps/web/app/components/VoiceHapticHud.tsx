'use client';
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { getHapticsEnabled, parseVoiceCommand, setHapticsEnabled, triggerHaptic } from '../lib/xrControls';

type SpeechRec = {
  continuous: boolean;
  interimResults: boolean;
  lang: string;
  onresult: ((e: { results: ArrayLike<ArrayLike<{ transcript: string }>> }) => void) | null;
  onerror: (() => void) | null;
  onend: (() => void) | null;
  start: () => void;
  stop: () => void;
};

// Hands-free Voice Navigation + Haptic Feedback HUD.
// Uses native Web Speech API (when browser-supported) and dispatches custom
// `sf-xr-command` events to the XR Blocks spatial workspace.
export default function VoiceHapticHud() {
  const router = useRouter();
  const [listening, setListening] = useState(false);
  const [haptics, setHaptics] = useState(true);
  const [supported, setSupported] = useState(false);
  const [status, setStatus] = useState('');
  const recRef = useRef<SpeechRec | null>(null);

  useEffect(() => {
    const w = window as unknown as { SpeechRecognition?: new () => SpeechRec; webkitSpeechRecognition?: new () => SpeechRec };
    setSupported(Boolean(w.SpeechRecognition || w.webkitSpeechRecognition));
    setHaptics(getHapticsEnabled());
    return () => {
      try {
        recRef.current?.stop();
      } catch {
        /* noop */
      }
    };
  }, []);

  const toggleVoice = () => {
    triggerHaptic('tap');
    if (listening) {
      recRef.current?.stop();
      setListening(false);
      setStatus('Voice paused');
      return;
    }
    const w = window as unknown as { SpeechRecognition?: new () => SpeechRec; webkitSpeechRecognition?: new () => SpeechRec };
    const Ctor = w.SpeechRecognition || w.webkitSpeechRecognition;
    if (!Ctor) {
      setStatus('Voice unavailable in this browser');
      return;
    }
    const rec = new Ctor();
    rec.continuous = true;
    rec.interimResults = false;
    rec.lang = 'en-US';
    rec.onresult = (e) => {
      const lastIdx = e.results.length - 1;
      const transcript = e.results[lastIdx]?.[0]?.transcript ?? '';
      const action = parseVoiceCommand(transcript);
      if (!action) {
        setStatus(`Heard: "${transcript.slice(0, 32)}"`);
        return;
      }
      triggerHaptic('success');
      if (action.kind === 'navigate') {
        setStatus(`Voice → ${action.label}`);
        router.push(action.path);
      } else {
        setStatus(`XR cmd → ${action.command}`);
        window.dispatchEvent(new CustomEvent('sf-xr-command', { detail: action.command }));
      }
    };
    rec.onerror = () => setListening(false);
    rec.onend = () => setListening(false);
    recRef.current = rec;
    try {
      rec.start();
      setListening(true);
      setStatus('Listening… ("open xr blocks", "go to dashboard")');
    } catch {
      setListening(false);
      setStatus('Voice unavailable or permission denied');
    }
  };

  const toggleHaptics = () => {
    const next = !haptics;
    setHaptics(next);
    setHapticsEnabled(next);
    if (next) triggerHaptic('select');
  };

  return (
    <div
      style={{
        position: 'fixed',
        right: 16,
        bottom: 16,
        zIndex: 45,
        display: 'flex',
        alignItems: 'center',
        gap: 8,
        padding: '6px 10px',
        borderRadius: 999,
        background: 'rgba(9, 14, 29, 0.85)',
        border: '1px solid rgba(34, 211, 238, 0.28)',
        backdropFilter: 'blur(12px)',
        fontSize: 11,
        fontFamily: 'ui-monospace, monospace',
        color: '#cbd5e1',
      }}
    >
      <button
        type="button"
        onClick={toggleVoice}
        aria-pressed={listening}
        title={supported ? 'Hands-free voice navigation' : 'SpeechRecognition unavailable'}
        style={{
          border: 'none',
          background: listening ? 'rgba(34, 211, 238, 0.22)' : 'transparent',
          color: listening ? '#22d3ee' : '#cbd5e1',
          borderRadius: 999,
          padding: '5px 10px',
          cursor: 'pointer',
          font: 'inherit',
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
        }}
      >
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d="M12 2a3 3 0 0 0-3 3v7a3 3 0 0 0 6 0V5a3 3 0 0 0-3-3z" />
          <path d="M19 10v2a7 7 0 0 1-14 0v-2" />
          <line x1="12" y1="19" x2="12" y2="22" />
        </svg>
        {listening ? 'LIVE' : 'VOICE'}
      </button>
      <button
        type="button"
        onClick={toggleHaptics}
        aria-pressed={haptics}
        title="Toggle haptic controller/device feedback"
        style={{
          border: 'none',
          background: haptics ? 'rgba(168, 85, 247, 0.22)' : 'transparent',
          color: haptics ? '#d8b4fe' : '#64748b',
          borderRadius: 999,
          padding: '5px 10px',
          cursor: 'pointer',
          font: 'inherit',
          display: 'inline-flex',
          alignItems: 'center',
          gap: 6,
        }}
      >
        <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden>
          <path d="M2 12h2M6 8v8M10 5v14M14 8v8M18 10v4M22 12h-2" />
        </svg>
        {haptics ? 'HAPTIC' : 'MUTED'}
      </button>
      {status && <span style={{ color: '#94a3b8', maxWidth: 220, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{status}</span>}
    </div>
  );
}
