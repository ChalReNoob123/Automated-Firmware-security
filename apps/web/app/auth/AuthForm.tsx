'use client';
import { useEffect, useRef, useState } from 'react';
import { useRouter } from 'next/navigation';
import { motion } from 'framer-motion';
import { Badge, Card, glassGlow } from '../components/ui';
import { getAccess, setAccess, setSessionId, API_URL } from '../lib/auth';
import { PW_RULES, pwChecks, pwStrong } from '../lib/pwRules';
import { sfxComplete, sfxDeny, sfxGrant, sfxSelect } from '../audio/sfx';
import { triggerHaptic } from '../lib/xrControls';

function CapsLockHint({ on }: { on: boolean }) {
  if (!on) return null;
  return (
    <p role="status" className="sf-capslock-pill">
      <span aria-hidden="true">▲</span> Caps Lock is active
    </p>
  );
}

function FieldIcon({ kind }: { kind: 'org' | 'user' | 'mail' | 'lock' }) {
  const props = {
    width: 15,
    height: 15,
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    strokeWidth: 1.8,
    strokeLinecap: 'round' as const,
    strokeLinejoin: 'round' as const,
    'aria-hidden': true as const,
    className: 'sf-field-icon',
  };
  if (kind === 'org') {
    return (
      <svg {...props}>
        <rect x="4" y="4" width="16" height="16" rx="2.5" />
        <path d="M9 9h2M13 9h2M9 13h2M13 13h2M10 20v-3h4v3" />
      </svg>
    );
  }
  if (kind === 'user') {
    return (
      <svg {...props}>
        <circle cx="12" cy="8" r="3.6" />
        <path d="M5.5 19.5c1.3-3.2 3.8-4.5 6.5-4.5s5.2 1.3 6.5 4.5" />
      </svg>
    );
  }
  if (kind === 'mail') {
    return (
      <svg {...props}>
        <rect x="3" y="5" width="18" height="14" rx="2.5" />
        <path d="M4 7l8 6 8-6" />
      </svg>
    );
  }
  return (
    <svg {...props}>
      <rect x="5" y="11" width="14" height="9" rx="2.2" />
      <path d="M8 11V7.5a4 4 0 0 1 8 0V11" />
    </svg>
  );
}

function GoogleEmblem() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" aria-hidden="true" style={{ flexShrink: 0 }}>
      <path fill="#4285F4" d="M22.56 12.25c0-.78-.07-1.53-.2-2.25H12v4.26h5.92c-.26 1.37-1.04 2.53-2.21 3.31v2.77h3.57c2.08-1.92 3.28-4.74 3.28-8.09z" />
      <path fill="#34A853" d="M12 23c2.97 0 5.46-.98 7.28-2.66l-3.57-2.77c-.98.66-2.23 1.06-3.71 1.06-2.86 0-5.29-1.93-6.16-4.53H2.18v2.84C3.99 20.53 7.7 23 12 23z" />
      <path fill="#FBBC05" d="M5.84 14.09c-.22-.66-.35-1.36-.35-2.09s.13-1.43.35-2.09V7.07H2.18C1.43 8.55 1 10.22 1 12s.43 3.45 1.18 4.93l2.85-2.22.81-.62z" />
      <path fill="#EA4335" d="M12 5.38c1.62 0 3.06.56 4.21 1.64l3.15-3.15C17.45 2.09 14.97 1 12 1 7.7 1 3.99 3.47 2.18 7.07l3.66 2.84c.87-2.6 3.3-4.53 6.16-4.53z" />
    </svg>
  );
}

export default function AuthForm({ mode }: { mode: 'login' | 'signup' }) {
  const router = useRouter();
  const [orgName, setOrgName] = useState('');
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [identifier, setIdentifier] = useState('');
  const [password, setPassword] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [code, setCode] = useState('');
  const [tempToken, setTempToken] = useState<string | null>(null);
  const [enroll, setEnroll] = useState<{ otpauthUrl: string; manualKey: string } | null>(null);
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);
  const [oauthLoading, setOauthLoading] = useState<'google' | null>(null);
  const [done, setDone] = useState('');
  const [remember, setRemember] = useState(false);
  const [caps, setCaps] = useState(false);
  const [copied, setCopied] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [useRec, setUseRec] = useState(false);
  const [rec, setRec] = useState('');
  const [recCodes, setRecCodes] = useState<string[] | null>(null);
  const [recNote, setRecNote] = useState('');
  const [inviteToken, setInviteToken] = useState<string | null>(null);
  const [ssoNote, setSsoNote] = useState('');
  const [nextTarget, setNextTarget] = useState('/');
  const [oauthStatus, setOauthStatus] = useState<{
    google: {
      configured: boolean;
      tokenSignInReady?: boolean;
      clientIdConfigured?: boolean;
      clientSecretConfigured?: boolean;
      clientId?: string;
      callbackUrl: string;
      consoleUrl: string;
      requiredEnv: string[];
      missingEnv?: string[];
    };
  } | null>(null);
  const [oauthGuide, setOauthGuide] = useState<{
    provider: 'google';
    callbackUrl: string;
    consoleUrl: string;
    requiredEnv: string[];
    missingEnv: string[];
    clientIdConfigured: boolean;
    tokenSignInReady?: boolean;
  } | null>(null);
  const [gisReady, setGisReady] = useState(false);
  const [copiedCallback, setCopiedCallback] = useState(false);
  const [copiedEnvSnippet, setCopiedEnvSnippet] = useState(false);
  const codeRef = useRef<HTMLInputElement>(null);
  const recRef = useRef<HTMLInputElement>(null);
  const gisSlotRef = useRef<HTMLDivElement>(null);
  const autoVerified = useRef(false);

  const safeNextPath = (raw: string | null) =>
    raw && /^\/(?![/\\])/.test(raw) && !raw.includes('\\') && !/[\r\n]/.test(raw) ? raw : '/';

  const loadOAuthStatus = async () => {
    const ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
    const timer = ctrl ? window.setTimeout(() => ctrl.abort(), 4500) : 0;
    try {
      const r = await fetch(`${API_URL}/v1/auth/oauth/status`, ctrl ? { signal: ctrl.signal } : undefined);
      if (r.ok) {
        const j = await r.json();
        setOauthStatus(j);
      }
    } catch {
      /* offline or starting up */
    } finally {
      if (timer) window.clearTimeout(timer);
    }
  };

  useEffect(() => {
    void loadOAuthStatus();
    const qs = new URLSearchParams(window.location.search);
    const inv = qs.get('invite');
    if (inv) setInviteToken(inv);
    const targetNext = safeNextPath(qs.get('next'));
    setNextTarget(targetNext);
    const oauthState = qs.get('oauth');
    const provider = qs.get('provider');
    if (oauthState === 'success') {
      void getAccess().then((tok) => {
        if (tok) {
          sfxComplete();
          triggerHaptic('success');
          router.replace(targetNext === '/' ? '/dashboard' : targetNext);
        } else {
          setSsoNote(`${provider ? provider.toUpperCase() + ' ' : ''}OAuth callback completed, waiting for valid refresh session.`);
        }
      });
    } else if (oauthState === '2fa') {
      const temp = qs.get('temp');
      if (temp) {
        setTempToken(temp);
        setSsoNote(`${provider ? provider.toUpperCase() + ' ' : ''}verified — complete your 6-digit authenticator step-up below.`);
        sfxSelect();
      }
    } else if (oauthState === 'error') {
      setErr(qs.get('reason') || 'OAuth authentication failed.');
    }
  }, [router]);

  useEffect(() => {
    if (tempToken) codeRef.current?.focus();
  }, [tempToken]);
  useEffect(() => {
    if (useRec) recRef.current?.focus();
  }, [useRec]);

  const post = async (path: string, body: unknown) => {
    const r = await fetch(`${API_URL}${path}`, {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) {
      const api = (j as { error?: string }).error;
      if (api) throw new Error(api);
      if (r.status === 429) throw new Error('Too many attempts — pause a minute and try again.');
      throw new Error(`HTTP ${r.status}`);
    }
    return j;
  };

  const signup = async () => {
    setBusy(true);
    setErr('');
    sfxSelect();
    triggerHaptic('tap');
    try {
      await post('/v1/auth/signup', { orgName: orgName.trim(), username: username.trim(), email: email.trim(), password });
      sfxGrant();
      triggerHaptic('success');
      setDone('Workspace created cleanly. Sign in with your username + password to enroll 2FA.');
      setIdentifier(email.trim());
    } catch (e) {
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const login = async () => {
    if (busy) return;
    setBusy(true);
    setErr('');
    sfxSelect();
    triggerHaptic('tap');
    try {
      const j = (await post('/v1/auth/login', { identifier: identifier.trim(), password, rememberMe: remember })) as {
        step: string;
        tempToken: string;
        otpauthUrl?: string;
        manualKey?: string;
      };
      setTempToken(j.tempToken);
      setEnroll(j.step === 'enroll' && j.otpauthUrl && j.manualKey ? { otpauthUrl: j.otpauthUrl, manualKey: j.manualKey } : null);
      setCode('');
      autoVerified.current = false;
      sfxGrant();
    } catch (e) {
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const verify = async (explicit?: string) => {
    const c = explicit ?? code;
    if (busy || !tempToken || c.length !== 6) return;
    setBusy(true);
    setErr('');
    try {
      const j = (await post('/v1/auth/verify-2fa', { tempToken, code: c.trim(), rememberMe: remember })) as {
        accessToken: string;
        sessionId?: string;
        recoveryCodes?: string[];
      };
      setAccess(j.accessToken);
      setSessionId(j.sessionId ?? null);
      sfxComplete();
      triggerHaptic('success');
      if (j.recoveryCodes?.length) {
        setRecCodes(j.recoveryCodes);
      } else {
        router.push(nextTarget);
      }
    } catch (e) {
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
      autoVerified.current = false;
    } finally {
      setBusy(false);
    }
  };

  const verifyRecovery = async () => {
    if (busy || !tempToken || rec.trim().length < 6) return;
    setBusy(true);
    setErr('');
    try {
      const j = (await post('/v1/auth/verify-2fa', { tempToken, recoveryCode: rec.trim(), rememberMe: remember })) as {
        accessToken: string;
        sessionId?: string;
        recoveryRemaining?: number;
      };
      setAccess(j.accessToken);
      setSessionId(j.sessionId ?? null);
      sfxComplete();
      triggerHaptic('success');
      setRecNote(`Signed in with recovery code — ${j.recoveryRemaining ?? 0} unused left. Fresh 2FA enrollment triggers on next sign-in.`);
      setRec('');
    } catch (e) {
      sfxDeny();
      triggerHaptic('alert');
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const acceptInvite = async () => {
    if (busy || !inviteToken || !pwStrong(password)) return;
    setBusy(true);
    setErr('');
    try {
      const j = (await post('/v1/auth/accept-invite', { inviteToken, password })) as {
        step: string;
        tempToken: string;
        otpauthUrl?: string;
        manualKey?: string;
      };
      setInviteToken(null);
      setTempToken(j.tempToken);
      setEnroll(j.otpauthUrl && j.manualKey ? { otpauthUrl: j.otpauthUrl, manualKey: j.manualKey } : null);
      setCode('');
      autoVerified.current = false;
      sfxGrant();
    } catch (e) {
      sfxDeny();
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  };

  const googleClientId = oauthStatus?.google?.clientId;
  const googleTokenReady = Boolean(oauthStatus?.google?.tokenSignInReady && googleClientId);
  const rememberRef = useRef(remember);
  rememberRef.current = remember;

  useEffect(() => {
    if (!googleTokenReady || !googleClientId) return;
    let alive = true;
    const w = window as unknown as {
      google?: {
        accounts?: {
          id?: {
            initialize: (cfg: { client_id: string; callback: (r: { credential?: string }) => void; ux_mode?: 'popup' | 'redirect' }) => void;
            renderButton: (el: HTMLElement, opts: Record<string, unknown>) => void;
            prompt: () => void;
          };
        };
      };
    };

    const handleCredential = async (res: { credential?: string }) => {
      if (!res?.credential || !alive) return;
      setOauthLoading('google');
      setErr('');
      try {
        const j = (await post('/v1/auth/oauth/google/token', { credential: res.credential, rememberMe: rememberRef.current })) as {
          step?: string;
          tempToken?: string;
          accessToken?: string;
          sessionId?: string;
        };
        if (j.step === '2fa' && j.tempToken) {
          setTempToken(j.tempToken);
          setSsoNote('GOOGLE verified — complete your 6-digit authenticator step-up below.');
          sfxGrant();
        } else if (j.accessToken) {
          setAccess(j.accessToken);
          setSessionId(j.sessionId ?? null);
          sfxComplete();
          triggerHaptic('success');
          router.push(nextTarget === '/' ? '/dashboard' : nextTarget);
        }
      } catch (e) {
        sfxDeny();
        triggerHaptic('alert');
        setErr((e as Error).message);
      } finally {
        if (alive) setOauthLoading(null);
      }
    };

    const initGis = () => {
      const gis = w.google?.accounts?.id;
      if (!gis || !alive) return;
      gis.initialize({ client_id: googleClientId, callback: (r) => void handleCredential(r), ux_mode: 'popup' });
      if (gisSlotRef.current) {
        gisSlotRef.current.innerHTML = '';
        gis.renderButton(gisSlotRef.current, { theme: 'filled_black', size: 'large', shape: 'pill', text: mode === 'signup' ? 'signup_with' : 'continue_with', width: 280 });
      }
      setGisReady(true);
    };

    if (w.google?.accounts?.id) {
      initGis();
      return () => {
        alive = false;
      };
    }

    const existingScript = document.querySelector('script[data-sf-gis="1"]') as HTMLScriptElement | null;
    if (existingScript) {
      existingScript.addEventListener('load', initGis);
      return () => {
        alive = false;
        existingScript.removeEventListener('load', initGis);
      };
    }

    const sc = document.createElement('script');
    sc.src = 'https://accounts.google.com/gsi/client';
    sc.async = true;
    sc.defer = true;
    sc.dataset.sfGis = '1';
    const onErr = () => {
      if (alive) setGisReady(false);
    };
    sc.addEventListener('load', initGis);
    sc.addEventListener('error', onErr);
    document.head.appendChild(sc);
    return () => {
      alive = false;
      sc.removeEventListener('load', initGis);
      sc.removeEventListener('error', onErr);
    };
  }, [googleTokenReady, googleClientId, mode, nextTarget, router]);

  const launchOAuth = async () => {
    setSsoNote('');
    setOauthGuide(null);
    setCopiedCallback(false);
    setCopiedEnvSnippet(false);
    setErr('');
    if (!oauthStatus?.google?.configured && googleTokenReady) {
      sfxSelect();
      triggerHaptic('tap');
      const w = window as unknown as { google?: { accounts?: { id?: { prompt: () => void } } } };
      w.google?.accounts?.id?.prompt();
      gisSlotRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      const clientEditUrl = googleClientId
        ? `https://console.cloud.google.com/apis/credentials/oauthclient/${encodeURIComponent(googleClientId)}`
        : 'https://console.cloud.google.com/apis/credentials';
      setOauthGuide({
        provider: 'google',
        callbackUrl: window.location.origin,
        consoleUrl: clientEditUrl,
        requiredEnv: ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET'],
        missingEnv: oauthStatus?.google?.missingEnv ?? ['GOOGLE_CLIENT_SECRET'],
        clientIdConfigured: true,
        tokenSignInReady: true,
      });
      setSsoNote(
        `Google Sign-In uses your Client ID directly. If Google shows "Error 401: invalid_client / no registered origin", register ${window.location.origin} under Authorized JavaScript origins:`
      );
      return;
    }
    setOauthLoading('google');
    sfxSelect();
    triggerHaptic('tap');
    try {
      const r = await fetch(
        `${API_URL}/v1/auth/oauth/google/start?mode=${mode}&next=${encodeURIComponent(nextTarget === '/' ? '/dashboard' : nextTarget)}&format=json`
      );
      const j = (await r.json()) as {
        configured?: boolean;
        clientIdConfigured?: boolean;
        clientSecretConfigured?: boolean;
        authUrl?: string;
        callbackUrl?: string;
        consoleUrl?: string;
        requiredEnv?: string[];
        missingEnv?: string[];
        next?: string;
        error?: string;
      };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (j.configured && j.authUrl) {
        window.location.href = j.authUrl;
      } else {
        const callbackUrl = j.callbackUrl ?? `${API_URL}/v1/auth/oauth/google/callback`;
        const consoleUrl = j.consoleUrl ?? 'https://console.cloud.google.com/apis/credentials';
        const requiredEnv = j.requiredEnv ?? ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET'];
        const missingEnv = j.missingEnv?.length ? j.missingEnv : requiredEnv;
        const clientIdConfigured = Boolean(j.clientIdConfigured);
        setOauthGuide({ provider: 'google', callbackUrl, consoleUrl, requiredEnv, missingEnv, clientIdConfigured });
        setSsoNote(
          clientIdConfigured
            ? `Google Client ID detected — add ${missingEnv.join(' & ')} in .env to enable live redirect consent.`
            : `Google OAuth endpoint is active — configure ${missingEnv.join(' & ')} in .env.`
        );
      }
    } catch (e) {
      sfxDeny();
      setErr((e as Error).message);
    } finally {
      setOauthLoading(null);
    }
  };

  const copyOAuthCallback = async () => {
    if (!oauthGuide) return;
    try {
      await navigator.clipboard.writeText(oauthGuide.callbackUrl);
      setCopiedCallback(true);
      sfxSelect();
      window.setTimeout(() => setCopiedCallback(false), 1800);
    } catch {
      /* selectable fallback */
    }
  };

  const copyOAuthEnvSnippet = async () => {
    if (!oauthGuide) return;
    const snippet = oauthGuide.missingEnv.map((k) => `${k}=your_${k.toLowerCase()}_here`).join('\n');
    try {
      await navigator.clipboard.writeText(snippet);
      setCopiedEnvSnippet(true);
      sfxSelect();
      window.setTimeout(() => setCopiedEnvSnippet(false), 1800);
    } catch {
      /* selectable fallback */
    }
  };

  const launchSso = async () => {
    setSsoNote('');
    setErr('');
    try {
      const r = await fetch(`${API_URL}/v1/auth/sso/saml`);
      const j = (await r.json()) as { configured?: boolean; redirectUrl?: string };
      if (j.configured && j.redirectUrl) {
        try {
          const parsed = new URL(j.redirectUrl, window.location.origin);
          if (parsed.protocol === 'https:' || parsed.protocol === 'http:') {
            window.location.href = parsed.toString();
            return;
          }
        } catch {
          /* ignore malformed redirectUrl */
        }
        setErr('Invalid SSO redirect target rejected by client guard.');
      } else {
        setSsoNote('Enterprise SAML/OIDC SSO is ready on the API — configure SSO_IDP_LOGIN_URL in deployment env.');
      }
    } catch (e) {
      setErr((e as Error).message);
    }
  };

  const copyCodes = async () => {
    if (!recCodes) return;
    try {
      await navigator.clipboard.writeText(recCodes.join('\n'));
      setCopiedCodes(true);
      window.setTimeout(() => setCopiedCodes(false), 1800);
    } catch {
      /* selectable fallback */
    }
  };

  const downloadCodes = () => {
    if (!recCodes) return;
    const blob = new Blob([`SentinelForge Recovery Codes\n===========================\n${recCodes.join('\n')}\n`], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sentinelforge-recovery-codes.txt';
    document.body.appendChild(a);
    a.click();
    a.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const copyKey = async () => {
    if (!enroll) return;
    try {
      await navigator.clipboard.writeText(enroll.manualKey);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      /* selectable fallback */
    }
  };

  const checks = pwChecks(password);
  const strong = pwStrong(password);
  const strengthScore = checks.filter(Boolean).length;
  const strengthLabel =
    strengthScore >= 5 ? 'Hardware-Grade' : strengthScore >= 4 ? 'Strong' : strengthScore >= 3 ? 'Good' : strengthScore >= 1 ? 'Fair' : 'Enter Password';
  const strengthColor =
    strengthScore >= 5 ? '#34d399' : strengthScore >= 3 ? '#22d3ee' : strengthScore >= 1 ? '#f59e0b' : '#64748b';

  const googleReady = Boolean(oauthStatus?.google?.configured || oauthStatus?.google?.tokenSignInReady);
  const showOfficialGis = Boolean(googleTokenReady && !oauthStatus?.google?.configured && gisReady);

  const oauthBar = (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 16 }}>
      {!showOfficialGis && (
        <button
          type="button"
          className="sf-btn sf-oauth-btn"
          style={{ width: '100%' }}
          disabled={busy || oauthLoading !== null}
          onClick={() => void launchOAuth()}
        >
          <GoogleEmblem />
          <span>{oauthLoading === 'google' ? 'Connecting Google…' : mode === 'signup' ? 'Sign up with Google' : 'Continue with Google'}</span>
          {oauthStatus && (
            <span className={`sf-oauth-pill ${googleReady ? 'ready' : 'setup'}`}>
              {googleReady ? 'READY' : 'SETUP'}
            </span>
          )}
        </button>
      )}
      {googleTokenReady && !oauthStatus?.google?.configured && (
        <div style={{ display: gisReady ? 'flex' : 'none', justifyContent: 'center' }}>
          <div ref={gisSlotRef} aria-label="Google Sign-In" />
        </div>
      )}
      <div className="sf-oauth-divider">
        <span>Or continue with credentials</span>
      </div>
    </div>
  );

  const pwInputRow = (autoComplete: string, placeholder: string, labelText = 'Password') => (
    <div className="sf-field">
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <label className="sf-field-label" htmlFor={`sf-pw-${mode}`}>
          {labelText}
        </label>
        {mode === 'signup' && password.length > 0 && (
          <span style={{ fontSize: 10.5, fontWeight: 700, letterSpacing: 0.6, color: strengthColor }}>
            {strengthLabel}
          </span>
        )}
      </div>
      <div className="sf-field-wrap">
        <FieldIcon kind="lock" />
        <input
          id={`sf-pw-${mode}`}
          className="sf-input sf-input-with-icon"
          style={{ flex: 1, paddingRight: 64 }}
          name="password"
          aria-label="Password"
          autoComplete={autoComplete}
          type={showPw ? 'text' : 'password'}
          placeholder={placeholder}
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          onKeyUp={(e) => setCaps(e.getModifierState?.('CapsLock') ?? false)}
        />
        <button
          type="button"
          className="sf-pw-toggle"
          onClick={() => setShowPw((v) => !v)}
          aria-label={showPw ? 'Hide password' : 'Show password'}
        >
          {showPw ? 'Hide' : 'Show'}
        </button>
      </div>
    </div>
  );

  return (
    <motion.div initial={false} animate={{ opacity: 1, y: 0 }}>
      <Card
        style={{
          marginTop: 0,
          width: '100%',
          maxWidth: 454,
          position: 'relative',
          overflow: 'hidden',
          backdropFilter: 'blur(24px) saturate(145%)',
          WebkitBackdropFilter: 'blur(24px) saturate(145%)',
          borderColor: mode === 'login' ? 'rgba(34,211,238,0.28)' : 'rgba(168,85,247,0.3)',
          background: 'linear-gradient(165deg, rgba(6,12,30,0.78), rgba(2,6,23,0.88))',
          boxShadow: 'inset 0 1px 0 rgba(255,255,255,0.12), 0 32px 72px -12px rgba(2,6,23,0.85), 0 0 48px -18px rgba(34,211,238,0.3)',
        }}
      >
        <div className="sf-auth-vault-rim" aria-hidden="true" />
        <div className="sf-auth-mode-tabs">
          <a href="/login" className={mode === 'login' ? 'active' : ''}>
            Sign in
          </a>
          <a href="/signup" className={mode === 'signup' ? 'active' : ''}>
            Create workspace
          </a>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 8, gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 23, fontWeight: 800, letterSpacing: -0.4 }}>
            {mode === 'login' ? 'Operator Sign In' : 'Claim Tenant Workspace'}
          </h2>
          <Badge tone={mode === 'login' ? 'cyan' : 'violet'}>MFA + OAuth</Badge>
        </div>
        {mode === 'login' && (
          <div className="sf-auth-steps" aria-label="Authentication steps">
            <span className={tempToken === null && !recCodes ? 'active' : 'done'}>01 Identity</span>
            <span className={tempToken !== null && !recCodes ? 'active' : recCodes ? 'done' : ''}>02 2FA / TOTP</span>
            <span className={recCodes ? 'active' : ''}>03 Workspace</span>
          </div>
        )}
        <p style={{ color: '#94a3b8', fontSize: 13.5, margin: '0 0 16px', lineHeight: 1.55 }}>
          {mode === 'login'
            ? 'Authenticate via Google or password + hardware authenticator.'
            : 'Provision an isolated tenant org with Owner RBAC, TOTP 2FA, or instant Google provisioning.'}
        </p>

        {tempToken === null && oauthBar}

        {mode === 'signup' ? (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy && strong) void signup();
            }}
          >
            <div className="sf-field">
              <label className="sf-field-label" htmlFor="sf-signup-org">
                Organization Workspace
              </label>
              <div className="sf-field-wrap">
                <FieldIcon kind="org" />
                <input
                  id="sf-signup-org"
                  className="sf-input sf-input-with-icon"
                  name="orgName"
                  aria-label="Organization name"
                  placeholder="Sentinel Labs"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                />
              </div>
            </div>
            <div className="sf-field-row-2">
              <div className="sf-field">
                <label className="sf-field-label" htmlFor="sf-signup-user">
                  Operator Handle
                </label>
                <div className="sf-field-wrap">
                  <FieldIcon kind="user" />
                  <input
                    id="sf-signup-user"
                    className="sf-input sf-input-with-icon"
                    name="username"
                    aria-label="Username"
                    autoComplete="username"
                    placeholder="secops_lead"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                  />
                </div>
              </div>
              <div className="sf-field">
                <label className="sf-field-label" htmlFor="sf-signup-email">
                  Work Email
                </label>
                <div className="sf-field-wrap">
                  <FieldIcon kind="mail" />
                  <input
                    id="sf-signup-email"
                    className="sf-input sf-input-with-icon"
                    name="email"
                    aria-label="Email"
                    autoComplete="email"
                    placeholder="operator@company.com"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
              </div>
            </div>
            {pwInputRow('new-password', '10+ chars, mixed case + symbol', 'Master Password')}
            <CapsLockHint on={caps} />

            {/* Live strength bar + rule chips */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 5 }}>
              {[0, 1, 2, 3, 4].map((idx) => (
                <div
                  key={idx}
                  style={{
                    height: 4,
                    borderRadius: 4,
                    background: idx < strengthScore ? strengthColor : 'rgba(255,255,255,0.08)',
                    boxShadow: idx < strengthScore ? `0 0 10px ${strengthColor}55` : 'none',
                    transition: 'background 0.2s ease, box-shadow 0.2s ease',
                  }}
                />
              ))}
            </div>

            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {PW_RULES.map(([label], i) => (
                <li key={label} className={`sf-pw-chip ${checks[i] ? 'ok' : ''}`}>
                  <span>{checks[i] ? '✓' : '○'}</span> {label}
                </li>
              ))}
            </ul>
            <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || !strong} style={{ padding: '12px 16px', fontSize: 13.5, fontWeight: 700, marginTop: 2 }}>
              {busy ? 'Creating workspace…' : 'Create isolated workspace →'}
            </button>
            {done && (
              <p className="sf-auth-success">
                {done} <a href="/login" style={{ color: '#22d3ee', fontWeight: 700 }}>Sign in →</a>
              </p>
            )}
          </form>
        ) : inviteToken && tempToken === null ? (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              void acceptInvite();
            }}
          >
            <p style={{ color: '#67e8f9', fontSize: 13, margin: 0, padding: '8px 12px', borderRadius: 10, background: 'rgba(34,211,238,0.08)', border: '1px solid rgba(34,211,238,0.24)' }}>
              Workspace invitation detected — choose your password to activate and enroll MFA.
            </p>
            {pwInputRow('new-password', 'Choose password (10+ chars, mixed)')}
            <CapsLockHint on={caps} />
            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexWrap: 'wrap', gap: 6 }}>
              {PW_RULES.map(([label], i) => (
                <li key={label} className={`sf-pw-chip ${checks[i] ? 'ok' : ''}`}>
                  <span>{checks[i] ? '✓' : '○'}</span> {label}
                </li>
              ))}
            </ul>
            <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || !strong} style={{ padding: '12px 16px', fontSize: 13.5, fontWeight: 700 }}>
              {busy ? 'Activating invite…' : 'Set password & enroll MFA'}
            </button>
            <button type="button" className="sf-btn" onClick={() => setInviteToken(null)}>
              Use regular login instead
            </button>
          </form>
        ) : tempToken === null ? (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              void login();
            }}
          >
            <div className="sf-field">
              <label className="sf-field-label" htmlFor="sf-login-id">
                Email or Username
              </label>
              <div className="sf-field-wrap">
                <FieldIcon kind="user" />
                <input
                  id="sf-login-id"
                  className="sf-input sf-input-with-icon"
                  name="identifier"
                  aria-label="Email or username"
                  autoComplete="username"
                  placeholder="operator@company.com"
                  value={identifier}
                  onChange={(e) => setIdentifier(e.target.value)}
                />
              </div>
            </div>
            {pwInputRow('current-password', 'Enter operator password', 'Password')}
            <CapsLockHint on={caps} />
            <label className="sf-remember-row">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} style={{ accentColor: '#22d3ee' }} />
              <span>Keep device trusted for 30 days</span>
            </label>
            <button className="sf-btn sf-btn-accent" type="submit" disabled={busy} style={{ padding: '12px 16px', fontSize: 13.5, fontWeight: 700 }}>
              {busy ? 'Verifying credentials…' : 'Continue to 2FA →'}
            </button>
            <button className="sf-btn" type="button" onClick={() => void launchSso()} disabled={busy} style={{ fontSize: 12.5 }}>
              Enterprise SAML / OIDC SSO
            </button>
          </form>
        ) : recCodes ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <b style={{ color: '#fff', fontSize: 14.5 }}>Save your single-use recovery codes.</b>
            <p style={{ color: '#94a3b8', fontSize: 13, margin: 0, lineHeight: 1.55 }}>
              Shown <b style={{ color: '#fcd34d' }}>once only</b> — store them safely in your password manager.
            </p>
            <div className="sf-glass sf-recovery-grid" onPointerMove={glassGlow}>
              {recCodes.map((c) => (
                <code key={c}>{c}</code>
              ))}
            </div>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" className="sf-btn" style={{ flex: 1, fontSize: 12 }} onClick={() => void copyCodes()}>
                {copiedCodes ? '✓ Copied all 10' : 'Copy all 10'}
              </button>
              <button type="button" className="sf-btn" style={{ flex: 1, fontSize: 12 }} onClick={downloadCodes}>
                Download .txt
              </button>
            </div>
            <button className="sf-btn sf-btn-accent" type="button" onClick={() => router.push(nextTarget)} style={{ padding: '12px 16px', fontWeight: 700 }}>
              Saved — enter workspace →
            </button>
          </div>
        ) : recNote ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <p role="status" style={{ color: '#fcd34d', fontSize: 13, margin: 0, lineHeight: 1.55 }}>
              {recNote}
            </p>
            <button className="sf-btn sf-btn-accent" type="button" onClick={() => router.push(nextTarget)} style={{ padding: '12px 16px', fontWeight: 700 }}>
              Enter workspace →
            </button>
          </div>
        ) : (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 12 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (useRec) void verifyRecovery();
              else void verify();
            }}
          >
            {enroll ? (
              <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 14, fontSize: 13 }}>
                <b style={{ color: '#fff' }}>Enroll hardware / TOTP authenticator</b>
                <p style={{ color: '#94a3b8', margin: '6px 0' }}>Add this key to Google Authenticator, 1Password, or Authy, then enter the 6-digit code.</p>
                <div style={{ display: 'flex', gap: 8, alignItems: 'stretch' }}>
                  <code style={{ flex: 1, wordBreak: 'break-all', background: 'rgba(0,0,0,0.5)', borderRadius: 8, padding: 10, color: '#a5f3fc', fontSize: 12 }}>{enroll.manualKey}</code>
                  <button type="button" className="sf-btn" style={{ fontSize: 11.5, padding: '0 12px' }} onClick={() => void copyKey()}>
                    {copied ? '✓ Copied' : 'Copy'}
                  </button>
                </div>
              </div>
            ) : (
              <p style={{ fontSize: 13, color: '#94a3b8', margin: 0 }}>
                {useRec ? 'Enter one single-use recovery code.' : 'Enter the 6-digit TOTP verification code.'}
              </p>
            )}
            {useRec ? (
              <input
                ref={recRef}
                className="sf-input sf-otp-input"
                name="recoveryCode"
                aria-label="Recovery code"
                placeholder="XXXXX-XXXXX"
                autoComplete="off"
                maxLength={12}
                value={rec}
                onChange={(e) => setRec(e.target.value)}
                style={{ letterSpacing: 3, fontSize: 17, textTransform: 'uppercase' }}
              />
            ) : (
              <input
                ref={codeRef}
                className="sf-input sf-otp-input"
                name="code"
                aria-label="Two-factor code"
                autoComplete="one-time-code"
                placeholder="• • • • • •"
                inputMode="numeric"
                maxLength={6}
                value={code}
                onChange={(e) => {
                  const v = e.target.value.replace(/\D/g, '');
                  setCode(v);
                  if (v.length === 6 && !autoVerified.current && !busy) {
                    autoVerified.current = true;
                    void verify(v);
                  }
                }}
              />
            )}
            <label className="sf-remember-row">
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} style={{ accentColor: '#22d3ee' }} />
              <span>Keep device trusted for 30 days</span>
            </label>
            {useRec ? (
              <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || rec.trim().length < 6} style={{ padding: '12px 16px', fontWeight: 700 }}>
                {busy ? 'Checking code…' : 'Use recovery code'}
              </button>
            ) : (
              <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || code.length !== 6} style={{ padding: '12px 16px', fontWeight: 700 }}>
                {busy ? 'Verifying…' : 'Verify + Enter Workspace'}
              </button>
            )}
            {!enroll && (
              <button
                type="button"
                className="sf-btn"
                style={{ fontSize: 12 }}
                onClick={() => {
                  setUseRec((v) => !v);
                  setErr('');
                }}
                disabled={busy}
              >
                {useRec ? '← Use authenticator instead' : 'Lost phone? Use recovery code'}
              </button>
            )}
            <button
              className="sf-btn"
              type="button"
              onClick={() => {
                setTempToken(null);
                setEnroll(null);
                setCode('');
                setUseRec(false);
                setRec('');
              }}
              disabled={busy}
            >
              Back
            </button>
          </form>
        )}

        {ssoNote && (
          <div className="sf-oauth-guide">
            <div style={{ fontWeight: 700, color: '#67e8f9', marginBottom: 4 }}>{ssoNote}</div>
            {oauthGuide && (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 6 }}>
                <div style={{ fontSize: 12, color: '#cbd5e1', lineHeight: 1.5 }}>
                  1. {oauthGuide.tokenSignInReady ? 'Add this origin under Authorized JavaScript origins in ' : 'Register this callback URL in '}
                  <a
                    href={oauthGuide.consoleUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    style={{ color: '#22d3ee', fontWeight: 600 }}
                  >
                    Google Cloud OAuth Client →
                  </a>
                </div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8, flexWrap: 'wrap' }}>
                  <code style={{ flex: '1 1 220px', fontSize: 11, color: '#e2e8f0', background: 'rgba(2,6,23,0.75)', padding: '6px 8px', borderRadius: 6, overflowX: 'auto' }}>
                    {oauthGuide.callbackUrl}
                  </code>
                  <button type="button" className="sf-btn" style={{ fontSize: 11.5, padding: '5px 10px' }} onClick={() => void copyOAuthCallback()}>
                    {copiedCallback ? '✓ Copied URL' : oauthGuide.tokenSignInReady ? 'Copy JS origin' : 'Copy callback URL'}
                  </button>
                </div>
                {!oauthGuide.tokenSignInReady && (
                  <>
                    <div style={{ fontSize: 12, color: '#cbd5e1', lineHeight: 1.5 }}>
                      2. {oauthGuide.clientIdConfigured ? 'Client ID ✓ set. Add ' : 'Add '}
                      <code style={{ color: '#a5f3fc' }}>{oauthGuide.missingEnv.join(' & ')}</code> to repo root <code style={{ color: '#a5f3fc' }}>.env</code>, then re-check:
                    </div>
                    <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                      <button type="button" className="sf-btn" style={{ fontSize: 11.5, padding: '5px 10px' }} onClick={() => void copyOAuthEnvSnippet()}>
                        {copiedEnvSnippet ? '✓ Copied .env snippet' : 'Copy .env keys'}
                      </button>
                      <button
                        type="button"
                        className="sf-btn sf-btn-accent"
                        style={{ fontSize: 11.5, padding: '5px 10px' }}
                        onClick={() => void loadOAuthStatus().then(() => setSsoNote('OAuth provider status refreshed from server.'))}
                      >
                        Re-check status
                      </button>
                    </div>
                  </>
                )}
              </div>
            )}
          </div>
        )}
        {err && <p role="alert" className="sf-auth-error">{err}</p>}
      </Card>
    </motion.div>
  );
}
