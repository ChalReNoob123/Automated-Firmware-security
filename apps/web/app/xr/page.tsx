import { PageHeader } from '../motionKit';
import { XrCanvas } from '../canvases';
import XrBlocksStudio from './XrBlocksStudio';

export default function XrBlocksPage() {
  return (
    <>
      <XrCanvas />
      <main className="sf-page" style={{ maxWidth: 1240 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · XR BLOCKS SPATIAL WORKSPACE"
          title="Spatial Fleet & Firmware Twin."
          sub="Explore attested IoT endpoints, consensus findings, SIEM hash-chain alerts, and 24/7 watchdog health in interactive 3D and WebXR — with haptic feedback, voice commands, and live collaborator presence."
        />
        <div style={{ marginTop: 8 }}>
          <XrBlocksStudio />
        </div>
      </main>
    </>
  );
}
