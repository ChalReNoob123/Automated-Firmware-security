import { TelemetryCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import ProcessBanner from '../components/ProcessBanner';
import ThreatMonitor from '../dashboard/ThreatMonitor';
import ManualCommandPanel from '../components/ManualCommandPanel';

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
          <ProcessBanner
            moduleTag="SIEM · LB · 24/7 SELF-SCAN"
            title="Real-Time SIEM Hash-Chain, 24/7 Watchdog, Load Balancer & Self-Scanner Pipeline"
            summary="Streams tamper-evident hash-chained SIEM events over WebSockets, tracks runtime event-loop/heap/DB health, dispatches requests across application load-balancer nodes, and continuously audits the running platform for security regressions."
            engines={['SIEM Hash-Chain', '24/7 Watchdog', 'App Load Balancer', 'Self-Scanner']}
            inputsLabel="WebSocket audit stream, node latency metrics & runtime app security probes"
            outputsLabel="Verified chain integrity, node circuit states & live self-audit findings"
            steps={[
              { label: 'Stream & Verify', detail: 'Verify cryptographic prev_hash linkage across every incoming SIEM audit record.' },
              { label: 'Watchdog Probe', detail: 'Sample event-loop lag, heap pressure, and PostgreSQL pool health continuously.' },
              { label: 'Load Balance', detail: 'Route /v1/* traffic via Least Connections, Round Robin, or Weighted Latency with circuit breakers.' },
              { label: '24/7 Self-Scan', detail: 'Audit CSP headers, CORS, JWT secrets, rate-limiters, and Express route RBAC coverage.' },
            ]}
          />
          <ThreatMonitor />
          <ManualCommandPanel compact moduleKey="telemetry" />
        </div>
      </main>
    </>
  );
}
