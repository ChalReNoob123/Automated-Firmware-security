// Structured 4-column executive enterprise footer with categorized workbench
// navigation, playbooks/guides bar, security posture telemetry pills, and crisp colophon.
import { BrandMark } from './components/BrandLogo';
import { HydrationStatusPill } from './components/HydrationBoundary';

const FOOTER_GROUPS: { title: string; links: [string, string][] }[] = [
  {
    title: 'Command & Telemetry',
    links: [
      ['Forge Overview', '/'],
      ['Fleet Dashboard', '/dashboard'],
      ['Firmware Intake', '/intake'],
      ['SIEM & Watchdog', '/telemetry'],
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

const FOOTER_GUIDE_LINKS: [string, string][] = [
  ['Attack Playbooks', '/attacks/playbooks'],
  ['Intake Guide', '/intake/guide'],
  ['Device Lab Guide', '/lab/guide'],
  ['Emulator Guide', '/emulator/guide'],
  ['CVE Radar Guide', '/radar/guide'],
  ['Reports & VEX Guide', '/reports/guide'],
];

export default function Footer() {
  return (
    <footer className="sf-footer">
      <div className="sf-footer-glow" aria-hidden />
      <div className="sf-footer-inner">
        <div className="sf-footer-grid">
          <div className="sf-footer-brand-col">
            <div className="sf-footer-brand-lockup">
              <BrandMark size={28} />
              <div>
                <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span className="sf-footer-brand-name">SentinelForge</span>
                  <span className="sf-brand-ver">v3.5</span>
                </div>
                <span className="sf-footer-subbrand">AUTONOMOUS IOT &amp; FIRMWARE SECURITY OS</span>
              </div>
            </div>
            <p className="sf-footer-tagline">
              Deterministic firmware binary dissection, symbolic taint verification, QEMU digital twin replay, and live NVD/CIRCL CVE intelligence engineered for hardware red teams.
            </p>
            <div className="sf-footer-posture" aria-label="Security architecture guarantees">
              <span className="sf-footer-pill sf-footer-pill-live">
                <i aria-hidden /> PostgreSQL 16
              </span>
              <span className="sf-footer-pill">Zero-Trust RBAC</span>
              <span className="sf-footer-pill">SHA-256 SIEM</span>
              <span className="sf-footer-pill">60 Adversary Scenarios</span>
              <HydrationStatusPill />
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

        <div className="sf-footer-guides" aria-label="Interactive module reference guides">
          <span className="sf-footer-guides-label">REFERENCE GUIDES</span>
          <div className="sf-footer-guides-list">
            {FOOTER_GUIDE_LINKS.map(([label, href]) => (
              <a key={href} href={href} className="sf-footer-guide-chip">
                {label} →
              </a>
            ))}
          </div>
          <a href="#sf-main-content" className="sf-footer-top-link" aria-label="Jump to top of workspace">
            Top ↑
          </a>
        </div>

        <div className="sf-footer-metrics" aria-label="Platform capabilities overview">
          <span>60 Adversary Scenarios</span>
          <span>15 Multi-Page Workspaces</span>
          <span>120Hz 3D Glass Optics</span>
          <span>Terminal Provenance Verifier</span>
        </div>

        <div className="sf-footer-base">
          <span>SentinelForge Security OS · Predictive Firmware &amp; Hardware Assurance Workbench</span>
          <span className="sf-footer-meta">
            [ / ] Switch Sub-Pages · ? / F1 Help Drawer · Attestation-Gated &amp; SHA-256 Audited
          </span>
        </div>
      </div>
    </footer>
  );
}
