import './cinematic.css';
import AppShell from './components/AppShell';
import Cursor from './Cursor';
import ClickFx from './ClickFx';
import PointerGlow from './PointerGlow';
import { SpeedInsights } from '@vercel/speed-insights/next';
import type { ReactNode } from 'react';

export const metadata = {
  title: 'SentinelForge — Predictive IoT Vulnerability Discovery',
  description: 'Find uncatalogued flaws in IoT firmware and live devices, verify patches actually work, and react to new CVEs in minutes.',
};

export const viewport = { themeColor: '#020617' };

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en" suppressHydrationWarning>
      <body className="sf-body" style={{ background: '#020617', color: '#e2e8f0', margin: 0, fontFamily: 'system-ui' }} suppressHydrationWarning>
        <Cursor />
        <ClickFx />
        <PointerGlow />
        <AppShell>{children}</AppShell>
        {/* ambient nebula wash: behind all content, under every canvas */}
        <div className="sf-nebula" aria-hidden>
          <i />
        </div>
        <div className="sf-optics" aria-hidden>
          <i />
          <i />
        </div>
        {/* film grain veil: sits over everything (incl. preloader), under the cursor */}
        <div className="sf-grain" aria-hidden />
        <SpeedInsights />
      </body>
    </html>
  );
}
