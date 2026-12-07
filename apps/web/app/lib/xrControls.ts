'use client';
import { sfxBlip } from '../audio/sfx';

export type HapticKind = 'tap' | 'select' | 'alert' | 'success';

const PATTERNS: Record<HapticKind, number[]> = {
  tap: [10],
  select: [12, 18, 12],
  alert: [35, 30, 50],
  success: [12, 20, 16, 20, 28],
};

let hapticsEnabled = true;
let lastHapticAt = 0;
const activeXrSession: { session: XRSession | null } = { session: null };

export function setHapticsEnabled(on: boolean) {
  hapticsEnabled = on;
}

export function getHapticsEnabled(): boolean {
  return hapticsEnabled;
}

export function bindXrHapticSession(session: XRSession | null) {
  activeXrSession.session = session;
}

// Triggers WebXR controller haptic actuators when an XR session is live, falls
// back to navigator.vibrate on mobile/desktop controllers, and pairs with a
// subtle tactile audio blip when sound is enabled.
export function triggerHaptic(kind: HapticKind = 'tap') {
  if (!hapticsEnabled || typeof window === 'undefined') return;
  const now = performance.now();
  if (now - lastHapticAt < 45) return;
  lastHapticAt = now;
  try {
    if (typeof navigator !== 'undefined' && typeof navigator.vibrate === 'function') {
      navigator.vibrate(PATTERNS[kind]);
    }
    const xr = activeXrSession.session;
    if (xr?.inputSources) {
      const intensity = kind === 'alert' ? 0.9 : kind === 'select' ? 0.55 : 0.32;
      const durationMs = kind === 'alert' ? 85 : 32;
      for (const src of xr.inputSources) {
        const gp = src.gamepad as (Gamepad & { hapticActuators?: { pulse?: (v: number, d: number) => Promise<boolean> }[] }) | undefined;
        const act = gp?.hapticActuators?.[0];
        if (act && typeof act.pulse === 'function') {
          void act.pulse(intensity, durationMs).catch(() => undefined);
        }
      }
    }
    if (kind === 'alert') sfxBlip(210, 360, 0.06, 0.022);
    else if (kind === 'select') sfxBlip(640, 880, 0.028, 0.015);
    else if (kind === 'success') sfxBlip(784, 1175, 0.045, 0.02);
  } catch {
    /* haptics are progressive enhancement */
  }
}

export type VoiceAction =
  | { kind: 'navigate'; path: string; label: string }
  | { kind: 'xr-command'; command: 'next-block' | 'toggle-collab' | 'run-audit' | 'enter-xr' };

const ROUTE_COMMANDS: { match: RegExp; path: string; label: string }[] = [
  { match: /\b(home|forge|landing)\b/i, path: '/', label: 'Forge' },
  { match: /\b(dashboard|fleet|posture)\b/i, path: '/dashboard', label: 'Dashboard' },
  { match: /\b(intake|upload|binary|firmware)\b/i, path: '/intake', label: 'Firmware Intake' },
  { match: /\b(telemetry|siem|watchdog|stream)\b/i, path: '/telemetry', label: 'SIEM & Watchdog' },
  { match: /\b(xr|spatial|blocks|3d|vr|ar)\b/i, path: '/xr', label: 'XR Blocks' },
  { match: /\b(device|devices|usb|attest)\b/i, path: '/devices', label: 'Devices' },
  { match: /\b(lab|android)\b/i, path: '/lab', label: 'Device Lab' },
  { match: /\b(emulator|twin|qemu)\b/i, path: '/emulator', label: 'Emulator' },
  { match: /\b(attack|sim|adversary)\b/i, path: '/attacks', label: 'Attack Sim' },
  { match: /\b(audit|network|pentest)\b/i, path: '/audit', label: 'Endpoint Audit' },
  { match: /\b(radar|patch|cve|n-day)\b/i, path: '/radar', label: 'Radar' },
  { match: /\b(report|reports|export|vex)\b/i, path: '/reports', label: 'Reports' },
  { match: /\b(copilot|assistant|chat)\b/i, path: '/copilot', label: 'Copilot' },
  { match: /\b(account|security|mfa|totp)\b/i, path: '/account', label: 'Account' },
  { match: /\b(login|sign in)\b/i, path: '/login', label: 'Login' },
  { match: /\b(signup|register|sign up)\b/i, path: '/signup', label: 'Signup' },
];

export function parseVoiceCommand(transcript: string): VoiceAction | null {
  const t = transcript.trim();
  if (!t) return null;
  if (/\b(next block|next node|select next)\b/i.test(t)) return { kind: 'xr-command', command: 'next-block' };
  if (/\b(collaborat|sync room|share space)\b/i.test(t)) return { kind: 'xr-command', command: 'toggle-collab' };
  if (/\b(run audit|run pentest|scan endpoint|audit endpoint)\b/i.test(t)) return { kind: 'xr-command', command: 'run-audit' };
  if (/\b(enter xr|start vr|start ar|immersive)\b/i.test(t)) return { kind: 'xr-command', command: 'enter-xr' };
  for (const r of ROUTE_COMMANDS) {
    if (r.match.test(t)) return { kind: 'navigate', path: r.path, label: r.label };
  }
  return null;
}
