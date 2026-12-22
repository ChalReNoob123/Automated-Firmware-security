import { DashboardCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import MlDashboard from './MlDashboard';

export default function MlPage() {
  return (
    <>
      <DashboardCanvas />
      <main className="sf-page" style={{ maxWidth: 1180 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · ML & 3D STUDIO"
          title="Real-time ML detection & 3D UI gallery."
          sub={
            <>
              Sub-millisecond ensemble inference (Logistic Regression + MLP) for firmware vulnerability detection, live SSE alert reporting, model provenance metrics, and Blender-authored glTF 2.0 3D UI assets.
            </>
          }
        />
        <div style={{ marginTop: 8 }}>
          <MlDashboard />
        </div>
      </main>
    </>
  );
}
