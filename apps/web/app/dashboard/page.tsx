import { DashboardCanvas } from '../canvases';
import { PageHeader } from '../motionKit';
import Dashboard from './Dashboard';

export default function DashboardPage() {
  return (
    <>
      <DashboardCanvas />
      <main className="sf-page" style={{ maxWidth: 1180 }}>
        <PageHeader
          eyebrow="SENTINELFORGE v3 · FLEET POSTURE"
          title="One glance. Whole fleet."
          sub={
            <>
              Consensus health, priority queue, hardware twins, and firmware intake — organized into clean sub-pages inside one workspace. Export the story from{' '}
              <a href="/reports" style={{ color: '#22d3ee' }}>/reports</a>.
            </>
          }
        />
        <div style={{ marginTop: 8 }}>
          <Dashboard />
        </div>
      </main>
    </>
  );
}
