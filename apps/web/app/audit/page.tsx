import { AuditCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import AuditConsole from './AuditConsole';

export default function AuditPage() {
  return (
    <>
      <AuditCanvas />
      <main className="sf-page" style={{ maxWidth: 1180 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · IOT ENDPOINT & NETWORK AUDIT"
          title="Audit every endpoint."
          sub="Attestation-gated IoT endpoint posture verification, protocol state-machine probing, and real-time network telemetry anomaly analysis."
        />
        <div style={{ marginTop: 8 }}>
          <AuditConsole />
        </div>
      </main>
    </>
  );
}
