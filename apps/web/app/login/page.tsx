import { PageHeader } from '../motionKit';
import AuthForm from '../auth/AuthForm';
import AuthVideoStage from '../auth/AuthVideoStage';
import BrandLogo from '../components/BrandLogo';

const TRUST_HIGHLIGHTS = [
  {
    icon: 'shield' as const,
    title: 'Memory-Held JWT Access',
    sub: 'Tokens never touch browser storage — eliminating XSS persistence.',
  },
  {
    icon: 'oauth' as const,
    title: 'Google OAuth 2.0 + Hardware TOTP',
    sub: 'Single-use HMAC state paired with mandatory 2FA step-up when enrolled.',
  },
  {
    icon: 'refresh' as const,
    title: 'Refresh Reuse Detection & RBAC',
    sub: 'Replayed tokens revoke session families immediately under strict org isolation.',
  },
];

function MinimalIcon({ kind }: { kind: 'shield' | 'oauth' | 'refresh' }) {
  const props = { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', stroke: '#67e8f9', strokeWidth: 1.85, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true as const };
  if (kind === 'shield') {
    return (
      <svg {...props}>
        <path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" />
        <path d="M9.5 12l1.8 1.8 3.6-3.8" />
      </svg>
    );
  }
  if (kind === 'oauth') {
    return (
      <svg {...props}>
        <rect x="5" y="11" width="14" height="9" rx="2.2" />
        <path d="M8 11V7.5a4 4 0 0 1 8 0V11" />
      </svg>
    );
  }
  return (
    <svg {...props}>
      <polyline points="23 4 23 10 17 10" />
      <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10" />
    </svg>
  );
}

export default function LoginPage() {
  return (
    <div className="sf-auth-shell sf-auth-fullscreen">
      <AuthVideoStage mode="login" />
      <div className="sf-auth-overlay-content">
        <header className="sf-auth-topbar-minimal">
          <a href="/?preview=1" style={{ textDecoration: 'none' }} aria-label="SentinelForge overview">
            <BrandLogo size={38} />
          </a>
          <div className="sf-auth-topbar-right">
            <div className="sf-auth-telemetry-bar" aria-label="Security posture status">
              <span>
                <i /> PostgreSQL 16
              </span>
              <span>OAuth 2.0</span>
              <span>TOTP 2FA</span>
            </div>
            <a href="/?preview=1" className="sf-btn sf-auth-back-pill">
              ← Overview
            </a>
          </div>
        </header>

        <div className="sf-auth-executive-grid">
          <section className="sf-auth-editorial" aria-label="Platform security overview">
            <PageHeader
              eyebrow="ZERO-TRUST ACCESS"
              title="Back to the bench."
              sub="Authenticate with Google or operator credentials + hardware TOTP to resume your firmware security workspace."
            />
            <ul className="sf-auth-trust-list">
              {TRUST_HIGHLIGHTS.map((item) => (
                <li key={item.title} className="sf-auth-trust-row">
                  <span className="sf-auth-trust-icon">
                    <MinimalIcon kind={item.icon} />
                  </span>
                  <div>
                    <div className="sf-auth-trust-title">{item.title}</div>
                    <div className="sf-auth-trust-sub">{item.sub}</div>
                  </div>
                </li>
              ))}
            </ul>
          </section>

          <section className="sf-auth-vault-col" aria-label="Operator authentication form">
            <AuthForm mode="login" />
          </section>
        </div>

        <footer className="sf-auth-footer-bar">
          <span>SentinelForge Security OS · v3.0 · Zero-Trust Workbench</span>
        </footer>
      </div>
    </div>
  );
}
