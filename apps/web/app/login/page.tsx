import { LoginCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import ArtPanel from '../ArtPanel';
import AuthForm from '../auth/AuthForm';
import BrandLogo from '../components/BrandLogo';

const SECURITY_GUARDS = [
  ['Memory-Held JWT Access', 'Tokens never touch localStorage — immune to XSS theft.'],
  ['Google & GitHub OAuth 2.0', 'HMAC single-use state + forced TOTP step-up if enrolled.'],
  ['Refresh Reuse Detection', 'Rotated-out token replay kills the entire session family.'],
  ['Attestation + RBAC Gates', 'Every twin, binary scan, and endpoint audit is signed.'],
] as const;

export default function LoginPage() {
  return (
    <>
      <LoginCanvas />
      <div className="sf-page" style={{ maxWidth: 1200, paddingTop: 28 }}>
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
              sub="Authenticate with Google, GitHub, or password + TOTP to resume your firmware lab."
            />
            <div style={{ marginTop: 14 }}>
              <AuthForm mode="login" />
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <ArtPanel variant="fluid" height={340} className="sf-auth-art">
              <div className="sf-caption-eyebrow">OPERATIONS CONSOLE</div>
              <div className="sf-caption-title">Your session, your tenancy</div>
              <div className="sf-caption-sub">
                Strict cross-tenant isolation, WebSocket origin validation, and cryptographic SIEM audit trails protect every device session.
              </div>
            </ArtPanel>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
              {SECURITY_GUARDS.map(([title, desc]) => (
                <div key={title} className="sf-glass" style={{ borderRadius: 12, padding: '12px 14px' }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: '#67e8f9', marginBottom: 4 }}>{title}</div>
                  <div style={{ fontSize: 12, color: '#94a3b8', lineHeight: 1.45 }}>{desc}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </>
  );
}
