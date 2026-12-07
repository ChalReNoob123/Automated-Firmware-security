import { PageHeader } from '../motionKit';
import AuthForm from '../auth/AuthForm';
import AuthVideoStage from '../auth/AuthVideoStage';
import BrandLogo from '../components/BrandLogo';

const ENROLLMENT_HIGHLIGHTS = [
  {
    icon: 'partition' as const,
    title: 'Isolated Multi-Tenant Org',
    sub: 'Dedicated PostgreSQL workspace partitions strictly scoped by verified orgId.',
  },
  {
    icon: 'mfa' as const,
    title: 'Hardware-Grade Credentials + MFA',
    sub: 'High-cost password hashing paired with TOTP enrollment and 10 recovery codes.',
  },
  {
    icon: 'siem' as const,
    title: 'Tamper-Evident SHA-256 Audit Chain',
    sub: 'Every firmware carve, twin execution, and user role update logs to SIEM.',
  },
];

function SignupIcon({ kind }: { kind: 'partition' | 'mfa' | 'siem' }) {
  const props = { width: 16, height: 16, viewBox: '0 0 24 24', fill: 'none', stroke: '#d8b4fe', strokeWidth: 1.85, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const, 'aria-hidden': true as const };
  if (kind === 'partition') {
    return (
      <svg {...props}>
        <path d="M12 3l7 4v10l-7 4-7-4V7l7-4z" />
        <path d="M12 12l7-4M12 12v9M12 12L5 8" />
      </svg>
    );
  }
  if (kind === 'mfa') {
    return (
      <svg {...props}>
        <rect x="5" y="11" width="14" height="9" rx="2.2" />
        <path d="M8 11V7.5a4 4 0 0 1 8 0V11" />
      </svg>
    );
  }
  return (
    <svg {...props}>
      <path d="M4 17l5-5 4 3 7-8" />
      <path d="M16 7h4v4" />
    </svg>
  );
}

export default function SignupPage() {
  return (
    <div className="sf-auth-shell sf-auth-fullscreen">
      <AuthVideoStage mode="signup" />
      <div className="sf-auth-overlay-content">
        <header className="sf-auth-topbar-minimal">
          <a href="/?preview=1" style={{ textDecoration: 'none' }} aria-label="SentinelForge overview">
            <BrandLogo size={38} />
          </a>
          <div className="sf-auth-topbar-right">
            <div className="sf-auth-telemetry-bar" aria-label="Tenant isolation status">
              <span>
                <i /> Org Isolation
              </span>
              <span>Scrypt + MFA</span>
              <span>SIEM Ledger</span>
            </div>
            <a href="/?preview=1" className="sf-btn sf-auth-back-pill">
              ← Overview
            </a>
          </div>
        </header>

        <div className="sf-auth-executive-grid">
          <section className="sf-auth-editorial" aria-label="Workspace enrollment overview">
            <PageHeader
              eyebrow="TENANT ENROLLMENT"
              title="Claim your workspace."
              sub="Provision an isolated PostgreSQL security lab with Owner RBAC, TOTP 2FA, and verified Google onboarding."
            />
            <ul className="sf-auth-trust-list">
              {ENROLLMENT_HIGHLIGHTS.map((item) => (
                <li key={item.title} className="sf-auth-trust-row">
                  <span className="sf-auth-trust-icon violet">
                    <SignupIcon kind={item.icon} />
                  </span>
                  <div>
                    <div className="sf-auth-trust-title">{item.title}</div>
                    <div className="sf-auth-trust-sub">{item.sub}</div>
                  </div>
                </li>
              ))}
            </ul>
          </section>

          <section className="sf-auth-vault-col" aria-label="Workspace creation form">
            <AuthForm mode="signup" />
          </section>
        </div>

        <footer className="sf-auth-footer-bar">
          <span>SentinelForge Security OS · v3.0 · Zero-Trust Workbench</span>
        </footer>
      </div>
    </div>
  );
}
