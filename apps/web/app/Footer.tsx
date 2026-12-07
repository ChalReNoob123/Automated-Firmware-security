// Structured 4-column executive enterprise footer with categorized workbench
// navigation, security architecture posture pills, and crisp bottom colophon.
import { BrandMark } from './components/BrandLogo';

const FOOTER_GROUPS: { title: string; links: [string, string][] }[] = [
  {
    title: 'Command & Telemetry',
    links: [
      ['Forge Overview', '/'],
      ['Fleet Dashboard', '/dashboard'],
      ['Firmware Intake', '/intake'],
      ['SIEM & Watchdog', '/telemetry'],
      ['XR Spatial Studio', '/xr'],
    ],
  },
  {
    title: 'Hardware & Twin',
    links: [
      ['Registered Devices', '/devices'],
      ['Android Device Lab', '/lab'],
      ['QEMU Emulator Twin', '/emulator'],
      ['Adversary Attack Sim', '/attacks'],
    ],
  },
  {
    title: 'Security & Intelligence',
    links: [
      ['Endpoint Audit', '/audit'],
      ['N-Day CVE Radar', '/radar'],
      ['Compliance Reports', '/reports'],
      ['Security Copilot', '/copilot'],
      ['Account Security', '/account'],
    ],
  },
];

export default function Footer() {
  return (
    <footer className="sf-footer">
      <div className="sf-footer-inner">
        <div className="sf-footer-grid">
          <div className="sf-footer-brand-col">
            <div className="sf-footer-brand-lockup">
              <BrandMark size={26} />
              <span className="sf-footer-brand-name">SentinelForge</span>
              <span className="sf-brand-ver">v3</span>
            </div>
            <p className="sf-footer-tagline">
              Predictive IoT firmware vulnerability discovery, symbolic constraint verification, and isolated digital twin telemetry built for modern hardware security teams.
            </p>
            <div className="sf-footer-posture" aria-label="Security architecture guarantees">
              <span className="sf-footer-pill">
                <i aria-hidden /> PostgreSQL 16
              </span>
              <span className="sf-footer-pill">Zero-Trust RBAC</span>
              <span className="sf-footer-pill">SHA-256 SIEM</span>
            </div>
          </div>

          {FOOTER_GROUPS.map((group) => (
            <nav key={group.title} className="sf-footer-col" aria-label={group.title}>
              <h3 className="sf-footer-col-title">{group.title}</h3>
              <ul className="sf-footer-links">
                {group.links.map(([label, href]) => (
                  <li key={href}>
                    <a href={href}>
                      <span className="sf-footer-link-dot" aria-hidden />
                      <span>{label}</span>
                    </a>
                  </li>
                ))}
              </ul>
            </nav>
          ))}
        </div>

        <div className="sf-footer-base">
          <span>SentinelForge Security OS · Predictive Firmware Workbench</span>
          <span className="sf-footer-meta">
            Attestation-gated · Deterministic verification · Audited evidence
          </span>
        </div>
      </div>
    </footer>
  );
}
