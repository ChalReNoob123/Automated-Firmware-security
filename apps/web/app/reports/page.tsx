import { ReportsCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import Reports from './Reports';

export default function ReportsPage() {
  return (
    <>
      <ReportsCanvas />
      <main className="sf-page" style={{ maxWidth: 1100 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · EVIDENCE & CVE ASSURANCE"
          title="Export the verdict."
          sub="CVE correlations, zero-day class estimates, attack simulator kill-chains, Markdown narratives, JSON, and CycloneDX VEX 1.5 — scoped per device or full fleet."
        />
        <div style={{ marginTop: 8 }}>
          <Reports />
        </div>
      </main>
    </>
  );
}
