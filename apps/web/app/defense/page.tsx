import { TelemetryCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import DefenseConsole from './DefenseConsole';

export default function DefensePage() {
  return (
    <>
      <TelemetryCanvas />
      <main className="sf-page" style={{ maxWidth: 1180 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · ZERO-TRUST DEFENSE"
          title="Blockchain ledger, AI isolation & anti-RE shield."
          sub={
            <>
              5-validator Ed25519 quorum ledger with smart-contract RBAC, AI-driven automatic node isolation, real-time API endpoint monitoring, HKDF/AES-256-GCM anti-reverse-engineering vault, and stateless endless puzzle tarpit.
            </>
          }
        />
        <div style={{ marginTop: 8 }}>
          <DefenseConsole />
        </div>
      </main>
    </>
  );
}
