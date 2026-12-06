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
    <p role="status" style={{ color: '#fcd34d', fontSize: 12, margin: 0 }}>
      ⚠ Caps Lock is active
    </p>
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
  const [oauthLoading, setOauthLoading] = useState<'google' | 'github' | null>(null);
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
    github: {
      configured: boolean;
      tokenSignInReady?: boolean;
      clientIdConfigured?: boolean;
      clientSecretConfigured?: boolean;
      callbackUrl: string;
      consoleUrl: string;
      createAppUrl?: string;
      requiredEnv: string[];
      missingEnv?: string[];
    };
  } | null>(null);
  const [oauthGuide, setOauthGuide] = useState<{
    provider: 'google' | 'github';
    callbackUrl: string;
    consoleUrl: string;
    createAppUrl?: string;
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

  const safeNextPath = (raw: string | null) => (raw && /^\/(?!\/)/.test(raw) ? raw : '/');

  const loadOAuthStatus = async () => {
    try {
      const r = await fetch(`${API_URL}/v1/auth/oauth/status`, { signal: AbortSignal.timeout(4000) });
      if (r.ok) {
        const j = await r.json();
        setOauthStatus(j);
      }
    } catch {
      /* offline or starting up */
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
        const j = (await post('/v1/auth/oauth/google/token', { credential: res.credential, rememberMe: remember })) as {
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
    sc.onload = initGis;
    document.head.appendChild(sc);
    return () => {
      alive = false;
    };
  }, [googleTokenReady, googleClientId, mode, nextTarget, remember, router]);

  const launchOAuth = async (provider: 'google' | 'github') => {
    setSsoNote('');
    setOauthGuide(null);
    setCopiedCallback(false);
    setCopiedEnvSnippet(false);
    setErr('');
    if (provider === 'google' && !oauthStatus?.google?.configured && googleTokenReady) {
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
    setOauthLoading(provider);
    sfxSelect();
    triggerHaptic('tap');
    try {
      const r = await fetch(
        `${API_URL}/v1/auth/oauth/${provider}/start?mode=${mode}&next=${encodeURIComponent(nextTarget === '/' ? '/dashboard' : nextTarget)}&format=json`
      );
      const j = (await r.json()) as {
        configured?: boolean;
        clientIdConfigured?: boolean;
        clientSecretConfigured?: boolean;
        authUrl?: string;
        callbackUrl?: string;
        consoleUrl?: string;
        createAppUrl?: string;
        requiredEnv?: string[];
        missingEnv?: string[];
        next?: string;
        error?: string;
      };
      if (!r.ok) throw new Error(j.error ?? `HTTP ${r.status}`);
      if (j.configured && j.authUrl) {
        window.location.href = j.authUrl;
      } else {
        const callbackUrl = j.callbackUrl ?? `${API_URL}/v1/auth/oauth/${provider}/callback`;
        const consoleUrl =
          j.consoleUrl ??
          (provider === 'google' ? 'https://console.cloud.google.com/apis/credentials' : 'https://github.com/settings/developers');
        const createAppUrl = j.createAppUrl ?? (provider === 'github' ? oauthStatus?.github?.createAppUrl : undefined);
        const requiredEnv =
          j.requiredEnv ??
          (provider === 'google'
            ? ['GOOGLE_CLIENT_ID', 'GOOGLE_CLIENT_SECRET']
            : ['GITHUB_CLIENT_ID', 'GITHUB_CLIENT_SECRET']);
        const missingEnv = j.missingEnv?.length ? j.missingEnv : requiredEnv;
        const clientIdConfigured = Boolean(j.clientIdConfigured);
        setOauthGuide({ provider, callbackUrl, consoleUrl, createAppUrl, requiredEnv, missingEnv, clientIdConfigured });
        setSsoNote(
          clientIdConfigured
            ? `${provider === 'google' ? 'Google' : 'GitHub'} Client ID detected — add ${missingEnv.join(' & ')} in .env to enable live redirect consent.`
            : `${provider === 'google' ? 'Google' : 'GitHub'} OAuth endpoint is active — configure ${missingEnv.join(' & ')} in .env.`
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
        window.location.href = j.redirectUrl;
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
    URL.revokeObjectURL(url);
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

  const googleReady = Boolean(oauthStatus?.google?.configured || oauthStatus?.google?.tokenSignInReady);
  const githubReady = Boolean(oauthStatus?.github?.configured);

  const oauthBar = (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 10, marginBottom: 16 }}>
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 10 }}>
        <button
          type="button"
          className="sf-btn sf-oauth-btn"
          disabled={busy || oauthLoading !== null}
          onClick={() => void launchOAuth('google')}
        >
          <svg width="17" height="17" viewBox="0 0 24 24" aria-hidden="true">
            <path fill="#EA4335" d="M12 10.2v3.9h5.5c-.2 1.3-1.5 3.8-5.5 3.8-3.3 0-6-2.7-6-6s2.7-6 6-6c1.9 0 3.1.8 3.9 1.5l2.7-2.6C16.9 3.2 14.7 2.2 12 2.2 6.6 2.2 2.2 6.6 2.2 12s4.4 9.8 9.8 9.8c5.7 0 9.4-4 9.4-9.6 0-.7-.1-1.2-.2-1.7H12z" />
          </svg>
          <span>{oauthLoading === 'google' ? 'Connecting…' : 'Google'}</span>
          {oauthStatus && (
            <span className={`sf-oauth-pill ${googleReady ? 'ready' : 'setup'}`}>
              {googleReady ? 'READY' : 'SETUP'}
            </span>
          )}
        </button>
        <button
          type="button"
          className="sf-btn sf-oauth-btn"
          disabled={busy || oauthLoading !== null}
          onClick={() => void launchOAuth('github')}
        >
          <svg width="17" height="17" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true">
            <path
              fillRule="evenodd"
              clipRule="evenodd"
              d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"
            />
          </svg>
          <span>{oauthLoading === 'github' ? 'Connecting…' : 'GitHub'}</span>
          {oauthStatus && (
            <span className={`sf-oauth-pill ${githubReady ? 'ready' : 'setup'}`}>
              {githubReady ? 'READY' : 'SETUP'}
            </span>
          )}
        </button>
      </div>
      {googleTokenReady && !oauthStatus?.google?.configured && (
        <div style={{ display: gisReady ? 'flex' : 'none', justifyContent: 'center' }}>
          <div ref={gisSlotRef} aria-label="Official Google Sign-In button" />
        </div>
      )}
      <div className="sf-oauth-divider">
        <span>OR CONTINUE WITH PASSWORD</span>
      </div>
    </div>
  );

  const pwInputRow = (autoComplete: string, placeholder: string) => (
    <div style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
      <input
        className="sf-input"
        style={{ flex: 1 }}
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
        className="sf-btn"
        style={{ padding: '8px 11px', fontSize: 11.5 }}
        onClick={() => setShowPw((v) => !v)}
        aria-label={showPw ? 'Hide password' : 'Show password'}
      >
        {showPw ? 'Hide' : 'Show'}
      </button>
    </div>
  );

  return (
    <motion.div initial={false} animate={{ opacity: 1, y: 0 }}>
      <Card style={{ marginTop: 0, maxWidth: 480, borderColor: 'rgba(34,211,238,0.22)' }}>
        <div style={{ display: 'flex', gap: 6, marginBottom: 16, padding: 4, borderRadius: 12, background: 'rgba(2,6,23,0.7)', border: '1px solid rgba(255,255,255,0.08)' }}>
          <a
            href="/login"
            className={mode === 'login' ? 'sf-btn sf-btn-accent' : 'sf-btn'}
            style={{ flex: 1, textAlign: 'center', fontSize: 12.5, padding: '8px 10px', border: mode === 'login' ? undefined : 'none', background: mode === 'login' ? undefined : 'transparent' }}
          >
            Sign in
          </a>
          <a
            href="/signup"
            className={mode === 'signup' ? 'sf-btn sf-btn-accent' : 'sf-btn'}
            style={{ flex: 1, textAlign: 'center', fontSize: 12.5, padding: '8px 10px', border: mode === 'signup' ? undefined : 'none', background: mode === 'signup' ? undefined : 'transparent' }}
          >
            Create workspace
          </a>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 6, gap: 8 }}>
          <h2 style={{ margin: 0, fontSize: 22 }}>{mode === 'login' ? 'Operator Sign In' : 'Claim Tenant Workspace'}</h2>
          <Badge tone="cyan">MFA + OAUTH</Badge>
        </div>
        {mode === 'login' && (
          <div className="sf-auth-steps" aria-label="Authentication steps">
            <span className={tempToken === null && !recCodes ? 'active' : 'done'}>01 Identity</span>
            <span className={tempToken !== null && !recCodes ? 'active' : recCodes ? 'done' : ''}>02 2FA / TOTP</span>
            <span className={recCodes ? 'active' : ''}>03 Workspace</span>
          </div>
        )}
        <p style={{ color: '#94a3b8', fontSize: 13.5, margin: '0 0 16px', lineHeight: 1.5 }}>
          {mode === 'login'
            ? 'Authenticate via Google, GitHub, or password + hardware authenticator.'
            : 'Provision an isolated tenant org with Owner RBAC, TOTP 2FA, or instant Google/GitHub provisioning.'}
        </p>

        {tempToken === null && oauthBar}

        {mode === 'signup' ? (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
            onSubmit={(e) => {
              e.preventDefault();
              if (!busy && strong) void signup();
            }}
          >
            <input className="sf-input" name="orgName" aria-label="Organization name" placeholder="Organization name (e.g. Sentinel Labs)" value={orgName} onChange={(e) => setOrgName(e.target.value)} />
            <input className="sf-input" name="username" aria-label="Username" autoComplete="username" placeholder="Username (letters, numbers, _ . -)" value={username} onChange={(e) => setUsername(e.target.value)} />
            <input className="sf-input" name="email" aria-label="Email" autoComplete="email" placeholder="operator@company.com" value={email} onChange={(e) => setEmail(e.target.value)} />
            {pwInputRow('new-password', 'Password (10+ chars, mixed case + symbol)')}
            <CapsLockHint on={caps} />

            {/* Live strength bar + rule chips */}
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(5, 1fr)', gap: 4 }}>
              {[0, 1, 2, 3, 4].map((idx) => (
                <div
                  key={idx}
                  style={{
                    height: 4,
                    borderRadius: 4,
                    background:
                      idx < strengthScore
                        ? strengthScore >= 5
                          ? '#34d399'
                          : strengthScore >= 3
                            ? '#22d3ee'
                            : '#f59e0b'
                        : 'rgba(255,255,255,0.08)',
                    transition: 'background 0.2s ease',
                  }}
                />
              ))}
            </div>

            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexWrap: 'wrap', gap: '4px 12px' }}>
              {PW_RULES.map(([label], i) => (
                <li key={label} style={{ fontSize: 11.5, letterSpacing: 0.4, color: checks[i] ? '#6ee7b7' : '#64748b' }}>
                  {checks[i] ? '✓' : '○'} {label}
                </li>
              ))}
            </ul>
            <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || !strong}>
              {busy ? 'Creating workspace…' : 'Create isolated workspace'}
            </button>
            {done && (
              <p style={{ color: '#6ee7b7', fontSize: 13, margin: 0 }}>
                {done} <a href="/login" style={{ color: '#22d3ee' }}>Sign in →</a>
              </p>
            )}
          </form>
        ) : inviteToken && tempToken === null ? (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
            onSubmit={(e) => {
              e.preventDefault();
              void acceptInvite();
            }}
          >
            <p style={{ color: '#22d3ee', fontSize: 13, margin: 0 }}>Workspace invitation detected — choose your password to activate and enroll MFA.</p>
            {pwInputRow('new-password', 'Choose password (10+ chars, mixed)')}
            <CapsLockHint on={caps} />
            <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexWrap: 'wrap', gap: '4px 12px' }}>
              {PW_RULES.map(([label], i) => (
                <li key={label} style={{ fontSize: 11.5, letterSpacing: 0.4, color: checks[i] ? '#6ee7b7' : '#64748b' }}>
                  {checks[i] ? '✓' : '○'} {label}
                </li>
              ))}
            </ul>
            <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || !strong}>
              {busy ? 'Activating invite…' : 'Set password & enroll MFA'}
            </button>
            <button type="button" className="sf-btn" onClick={() => setInviteToken(null)}>
              Use regular login instead
            </button>
          </form>
        ) : tempToken === null ? (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
            onSubmit={(e) => {
              e.preventDefault();
              void login();
            }}
          >
            <input className="sf-input" name="identifier" aria-label="Email or username" autoComplete="username" placeholder="Email or username" value={identifier} onChange={(e) => setIdentifier(e.target.value)} />
            {pwInputRow('current-password', 'Password')}
            <CapsLockHint on={caps} />
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: '#94a3b8', cursor: 'pointer' }}>
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} style={{ accentColor: '#22d3ee' }} />
              Stay signed in for 30 days
            </label>
            <button className="sf-btn sf-btn-accent" type="submit" disabled={busy}>
              {busy ? 'Verifying credentials…' : 'Continue to 2FA →'}
            </button>
            <button className="sf-btn" type="button" onClick={() => void launchSso()} disabled={busy}>
              Enterprise SAML / OIDC SSO
            </button>
          </form>
        ) : recCodes ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <b style={{ color: '#fff', fontSize: 14 }}>Save your single-use recovery codes.</b>
            <p style={{ color: '#94a3b8', fontSize: 13, margin: 0, lineHeight: 1.55 }}>
              Shown <b style={{ color: '#fcd34d' }}>once only</b> — store them safely in your password manager.
            </p>
            <div className="sf-glass" onPointerMove={glassGlow} style={{ borderRadius: 12, padding: 12, display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 6 }}>
              {recCodes.map((c) => (
                <code key={c} style={{ color: '#a5f3fc', fontSize: 12.5, letterSpacing: 1 }}>
                  {c}
                </code>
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
            <button className="sf-btn sf-btn-accent" type="button" onClick={() => router.push(nextTarget)}>
              Saved — enter workspace →
            </button>
          </div>
        ) : recNote ? (
          <div style={{ display: 'flex', flexDirection: 'column', gap: 12 }}>
            <p role="status" style={{ color: '#fcd34d', fontSize: 13, margin: 0, lineHeight: 1.55 }}>
              {recNote}
            </p>
            <button className="sf-btn sf-btn-accent" type="button" onClick={() => router.push(nextTarget)}>
              Enter workspace →
            </button>
          </div>
        ) : (
          <form
            method="post"
            style={{ display: 'flex', flexDirection: 'column', gap: 10 }}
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
                className="sf-input"
                name="recoveryCode"
                aria-label="Recovery code"
                placeholder="XXXXX-XXXXX"
                autoComplete="off"
                maxLength={12}
                value={rec}
                onChange={(e) => setRec(e.target.value)}
                style={{ letterSpacing: 3, textAlign: 'center', fontSize: 17, textTransform: 'uppercase' }}
              />
            ) : (
              <input
                ref={codeRef}
                className="sf-input"
                name="code"
                aria-label="Two-factor code"
                autoComplete="one-time-code"
                placeholder="123456"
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
                style={{ letterSpacing: 6, textAlign: 'center', fontSize: 20 }}
              />
            )}
            <label style={{ display: 'inline-flex', alignItems: 'center', gap: 8, fontSize: 13, color: '#94a3b8', cursor: 'pointer' }}>
              <input type="checkbox" checked={remember} onChange={(e) => setRemember(e.target.checked)} style={{ accentColor: '#22d3ee' }} />
              Stay signed in for 30 days
            </label>
            {useRec ? (
              <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || rec.trim().length < 6}>
                {busy ? 'Checking code…' : 'Use recovery code'}
              </button>
            ) : (
              <button className="sf-btn sf-btn-accent" type="submit" disabled={busy || code.length !== 6}>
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
                  1. {oauthGuide.tokenSignInReady ? 'Add this origin under Authorized JavaScript origins in ' : oauthGuide.createAppUrl ? 'Create a GitHub OAuth App (Homepage & callback pre-filled) at ' : 'Register this callback URL in '}
                  <a
                    href={oauthGuide.createAppUrl ?? oauthGuide.consoleUrl}
                    target="_blank"
                    rel="noopener noreferrer"
                    style={{ color: '#22d3ee', fontWeight: 600 }}
                  >
                    {oauthGuide.provider === 'google' ? 'Google Cloud OAuth Client →' : 'New GitHub OAuth App →'}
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
        {err && <p role="alert" style={{ color: '#f87171', fontSize: 13, margin: '10px 0 0' }}>{err}</p>}
      </Card>
    </motion.div>
  );
}
