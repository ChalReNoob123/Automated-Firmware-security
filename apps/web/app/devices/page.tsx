import { DevicesCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import UsbConnector from '../UsbConnector';
import ManualCommandPanel from '../components/ManualCommandPanel';

export default function DevicesPage() {
  return (
    <>
      <DevicesCanvas />
      <main className="sf-page">
        <PageHeader
          eyebrow="SENTINELFORGE v3 · CONNECTED HARDWARE"
          title="USB & Wireless Devices. Attested live."
          sub="SentinelForge auto-detects plugged-in USB probes alongside Wi-Fi and Bluetooth/BLE wireless radios, binds them to firmware binaries, and launches them straight into the Device Lab emulator."
        />
        <div style={{ marginTop: 8 }}>
          <UsbConnector />
        </div>
        <div style={{ display: 'flex', gap: 12, marginTop: 18, flexWrap: 'wrap' }}>
          <a className="sf-btn" href="/lab">Open device lab →</a>
          <a className="sf-btn" href="/emulator">Boot a twin →</a>
          <a className="sf-btn" href="/devices/guide">Hardware Onboarding &amp; CLI Guide →</a>
        </div>
        <ManualCommandPanel compact moduleKey="devices" />
      </main>
    </>
  );
}
