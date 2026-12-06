import { IntakeCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import FirmwareIntake from '../FirmwareIntake';

export default function IntakePage() {
  return (
    <>
      <IntakeCanvas />
      <main className="sf-page" style={{ maxWidth: 1120 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · FIRMWARE INTAKE & BINARY INTELLIGENCE"
          title="Acquire & dissect firmware."
          sub="Stream raw device binaries via SHA-256 ingestion: decompression bomb defense, ELF hardening inspection, Shannon entropy mapping, secret carving, and CycloneDX SBOM generation."
        />
        <div style={{ marginTop: 8 }}>
          <FirmwareIntake />
        </div>
      </main>
    </>
  );
}
