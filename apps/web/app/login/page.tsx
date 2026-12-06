import { LoginCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import AuthForm from '../auth/AuthForm';
import AuthShowcase, { type AuthGuardItem } from '../auth/AuthShowcase';
import BrandLogo from '../components/BrandLogo';

const SECURITY_GUARDS: readonly AuthGuardItem[] = [
  {
    id: 'jwt',
    icon: 'shield',
    title: 'Memory-Held JWT Access',
    metric: 'ZERO LOCALSTORAGE',
    desc: 'Tokens never touch browser storage — eliminating persistent XSS token extraction.',
  },
  {
    id: 'google',
    icon: 'oauth',
    title: 'Google OAuth 2.0',
    metric: 'HMAC STATE',
    desc: 'Cryptographic single-use state + forced TOTP step-up whenever hardware MFA is enrolled.',
  },
  {
    id: 'refresh',
    icon: 'refresh',
    title: 'Refresh Reuse Detection',
    metric: 'FAMILY REVOKE',
    desc: 'Replaying a rotated refresh token invalidates the entire session family immediately.',
  },
  {
    id: 'rbac',
    icon: 'rbac',
    title: 'Attestation + RBAC Gates',
    metric: 'SIGNED SCANS',
    desc: 'Every hardware twin, binary carve, and live endpoint audit runs inside org-scoped RBAC.',
  },
];

export default function LoginPage() {
  return (
    <div className="sf-auth-shell">
      <LoginCanvas />
      <div className="sf-auth-aura sf-auth-aura-cyan" aria-hidden="true" />
      <div className="sf-page" style={{ maxWidth: 1220, paddingTop: 24, paddingBottom: 40, width: '100%' }}>
        <header className="sf-auth-topbar">
          <a href="/?preview=1" style={{ textDecoration: 'none' }} aria-label="SentinelForge overview">
            <BrandLogo size={40} />
          </a>
          <div className="sf-auth-telemetry-bar" aria-label="Security posture status">
            <span>
              <i /> POSTGRESQL PERSISTED
            </span>
            <span>OAUTH2 HMAC STATE</span>
            <span>TOTP 2FA</span>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <a href="/?preview=1" className="sf-btn" style={{ padding: '7px 14px', fontSize: 12.5 }}>
              ← Preview Overview
            </a>
            <a href="/login" className="sf-btn sf-btn-accent" style={{ padding: '7px 14px', fontSize: 12.5 }} aria-current="page">
              Sign in
            </a>
            <a href="/signup" className="sf-btn" style={{ padding: '7px 14px', fontSize: 12.5 }}>
              Create workspace
            </a>
          </div>
        </header>

        <div className="sf-auth-split">
          <div>
            <PageHeader
              eyebrow="ZERO-TRUST ACCESS"
              title="Back to the bench."
              sub="Authenticate with Google or password + TOTP to resume your firmware lab."
            />
            <div style={{ marginTop: 16 }}>
              <AuthForm mode="login" />
            </div>
          </div>

          <AuthShowcase mode="login" guards={SECURITY_GUARDS} />
        </div>
      </div>
    </div>
  );
}
