// Compact, structured enterprise footer — eliminates vertical dead void
// while keeping direct navigation across all 14 security workbench modules.
import { BrandMark } from './components/BrandLogo';

const LINKS: [string, string][] = [
  ['Forge', '/'],
  ['Dashboard', '/dashboard'],
  ['Firmware Intake', '/intake'],
  ['SIEM & Watchdog', '/telemetry'],
  ['XR Blocks', '/xr'],
  ['Devices', '/devices'],
  ['Device Lab', '/lab'],
  ['Emulator', '/emulator'],
  ['Attack Sim', '/attacks'],
  ['Endpoint Audit', '/audit'],
  ['CVE Radar', '/radar'],
  ['Reports', '/reports'],
  ['Copilot', '/copilot'],
  ['Account', '/account'],
];

export default function Footer() {
  return (
    <footer className="sf-footer">
      <div className="sf-footer-inner">
        <div className="sf-footer-top">
          <div className="sf-footer-brand-col">
            <div style={{ display: 'inline-flex', alignItems: 'center', gap: 10 }}>
              <BrandMark size={24} />
              <span className="sf-footer-brand-name">SentinelForge</span>
              <span className="sf-brand-ver">v3</span>
            </div>
            <p className="sf-footer-tagline">
              Automated firmware vulnerability discovery, symbolic constraint verification, and digital twin telemetry.
            </p>
          </div>
          <nav className="sf-footer-links" aria-label="Footer">
            {LINKS.map(([label, href]) => (
              <a key={href} href={href}>
                {label}
              </a>
            ))}
          </nav>
        </div>

        <div className="sf-footer-base">
          <span>SentinelForge · Zero-Trust Firmware Security Workbench</span>
          <span>PostgreSQL persisted · Attestation-gated · Reproducible evidence</span>
        </div>
      </div>
    </footer>
  );
}
