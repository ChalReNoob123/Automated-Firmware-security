import { TelemetryCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import ThreatMonitor from '../dashboard/ThreatMonitor';

export default function TelemetryPage() {
  return (
    <>
      <TelemetryCanvas />
      <main className="sf-page" style={{ maxWidth: 1180 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · SIEM & 24/7 WATCHDOG"
          title="Live threat stream & diagnostics."
          sub="Tamper-evident hash-chained SIEM security telemetry pushed over WebSockets, paired with 24/7 event-loop, latency, heap, and database watchdog anomaly alerts."
        />
        <div style={{ marginTop: 8 }}>
          <ThreatMonitor />
        </div>
      </main>
    </>
  );
}
