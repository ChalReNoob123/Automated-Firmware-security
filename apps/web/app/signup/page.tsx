import { SignupCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import AuthForm from '../auth/AuthForm';
import AuthShowcase, { type AuthGuardItem } from '../auth/AuthShowcase';
import BrandLogo from '../components/BrandLogo';

const PROVISIONING_SPECS: readonly AuthGuardItem[] = [
  {
    id: 'partition',
    icon: 'partition',
    title: 'Isolated Multi-Tenant Org',
    metric: 'ORG PARTITIONED',
    desc: 'Separate PostgreSQL & workspace partitions scoped strictly by verified orgId.',
  },
  {
    id: 'mfa',
    icon: 'mfa',
    title: 'Hardware-Grade Password + MFA',
    metric: 'TOTP + 10 CODES',
    desc: 'High-effort scrypt/bcrypt credentials + mandatory TOTP + 10 single-use recovery codes.',
  },
  {
    id: 'google',
    icon: 'google',
    title: 'Instant OAuth Provisioning',
    metric: 'GOOGLE VERIFIED',
    desc: 'Claim and provision your workspace cleanly with verified Google identity.',
  },
  {
    id: 'siem',
    icon: 'siem',
    title: '24/7 Watchdog & SIEM Ready',
    metric: 'SHA-256 LEDGER',
    desc: 'Every tenant action streams to tamper-evident hash-chained cryptographic audit logs.',
  },
];

export default function SignupPage() {
  return (
    <div className="sf-auth-shell">
      <SignupCanvas />
      <div className="sf-auth-aura sf-auth-aura-violet" aria-hidden="true" />
      <div className="sf-page" style={{ maxWidth: 1220, paddingTop: 24, paddingBottom: 40, width: '100%' }}>
        <header className="sf-auth-topbar">
          <a href="/?preview=1" style={{ textDecoration: 'none' }} aria-label="SentinelForge overview">
            <BrandLogo size={40} />
          </a>
          <div className="sf-auth-telemetry-bar" aria-label="Tenant isolation status">
            <span>
              <i /> TENANT ORG ISOLATION
            </span>
            <span>SCRYPT + MFA</span>
            <span>SIEM CHAIN</span>
          </div>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <a href="/?preview=1" className="sf-btn" style={{ padding: '7px 14px', fontSize: 12.5 }}>
              ← Preview Overview
            </a>
            <a href="/login" className="sf-btn" style={{ padding: '7px 14px', fontSize: 12.5 }}>
              Sign in
            </a>
            <a href="/signup" className="sf-btn sf-btn-accent" style={{ padding: '7px 14px', fontSize: 12.5 }} aria-current="page">
              Create workspace
            </a>
          </div>
        </header>

        <div className="sf-auth-split">
          <div>
            <PageHeader
              eyebrow="TENANT ENROLLMENT"
              title="Claim your workspace."
              sub="Create an isolated PostgreSQL workspace with Owner RBAC, TOTP 2FA, and OAuth."
            />
            <div style={{ marginTop: 16 }}>
              <AuthForm mode="signup" />
            </div>
          </div>

          <AuthShowcase mode="signup" guards={PROVISIONING_SPECS} />
        </div>
      </div>
    </div>
  );
}
