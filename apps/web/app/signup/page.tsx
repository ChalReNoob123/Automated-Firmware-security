import { SignupCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import ArtPanel from '../ArtPanel';
import AuthForm from '../auth/AuthForm';
import BrandLogo from '../components/BrandLogo';

const PROVISIONING_SPECS = [
  ['Isolated Multi-Tenant Org', 'Separate PostgreSQL & memory partitions scoped by orgId.'],
  ['Hardware-Grade Password + MFA', 'bcrypt work factor + mandatory TOTP + 10 recovery codes.'],
  ['Instant OAuth Provisioning', 'Sign up cleanly with verified Google or GitHub identity.'],
  ['24/7 Watchdog & SIEM Ready', 'Every tenant action streams to tamper-evident SHA-256 chains.'],
] as const;

export default function SignupPage() {
  return (
    <>
      <SignupCanvas />
      <div className="sf-page" style={{ maxWidth: 1200, paddingTop: 28 }}>
        <header className="sf-auth-topbar">
          <a href="/?preview=1" style={{ textDecoration: 'none' }} aria-label="SentinelForge overview">
            <BrandLogo size={40} />
          </a>
          <div className="sf-auth-telemetry-bar" aria-label="Tenant isolation status">
            <span>
              <i /> TENANT ORG ISOLATION
            </span>
            <span>BCRYPT + MFA</span>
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
            <div style={{ marginTop: 14 }}>
              <AuthForm mode="signup" />
            </div>
          </div>

          <div style={{ display: 'flex', flexDirection: 'column', gap: 16 }}>
            <ArtPanel variant="holo" height={340} className="sf-auth-art">
              <div className="sf-caption-eyebrow">DIGITAL TWIN STANDBY</div>
              <div className="sf-caption-title">The twin awaits your first device</div>
              <div className="sf-caption-sub">
                Provision your workspace, verify hardware attestations, and analyze binaries with decompression-bomb & backdoor defenses.
              </div>
            </ArtPanel>
            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(220px, 1fr))', gap: 10 }}>
              {PROVISIONING_SPECS.map(([title, desc]) => (
                <div key={title} className="sf-glass" style={{ borderRadius: 12, padding: '12px 14px' }}>
                  <div style={{ fontSize: 12, fontWeight: 700, color: '#c4b5fd', marginBottom: 4 }}>{title}</div>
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
