import { DevicesCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import UsbConnector from '../UsbConnector';

export default function DevicesPage() {
  return (
    <>
      <DevicesCanvas />
      <main className="sf-page" style={{ maxWidth: 1180 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · CONNECTED HARDWARE"
          title="USB & Wireless Devices. Attested live."
          sub="SentinelForge auto-detects plugged-in USB probes alongside Wi-Fi and Bluetooth/BLE wireless radios, binds them to firmware binaries, and launches them straight into the Device Lab emulator."
        />
        <div style={{ marginTop: 8 }}>
          <UsbConnector />
        </div>
        <div style={{ display: 'flex', gap: 10, marginTop: 14, flexWrap: 'wrap', alignItems: 'center' }}>
          <a className="sf-btn" href="/lab">Open Device Lab →</a>
          <a className="sf-btn" href="/emulator">Boot a Twin →</a>
          <a className="sf-btn" href="/devices/guide">Hardware Onboarding &amp; CLI Guide →</a>
        </div>
      </main>
    </>
  );
}
