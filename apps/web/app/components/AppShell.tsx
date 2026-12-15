'use client';
import dynamic from 'next/dynamic';
import { useEffect } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import type { ReactNode } from 'react';
import { getAccess } from '../lib/auth';
import Nav from '../Nav';
import Footer from '../Footer';
import AudioBoot from '../audio/AudioBoot';

const ScrollProgress = dynamic(() => import('../ScrollProgress'), { ssr: false });
const RouteCurtain = dynamic(() => import('../RouteCurtain'), { ssr: false });
const VoiceHapticHud = dynamic(() => import('./VoiceHapticHud'), { ssr: false });

const AUTH_ROUTES = new Set(['/login', '/signup']);

/**
 * Deterministic workspace layout & entry gate.
 * - Standalone routes (/login, /signup) render without sidebar chrome.
 * - Opening `/` unauthenticated routes into `/login` before entering the app
 *   (unless `?preview=1` is passed explicitly from the portal header).
 */
export default function AppShell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const standaloneAuth = AUTH_ROUTES.has(pathname);

  useEffect(() => {
    if (standaloneAuth) return;
    if (pathname !== '/') return;
    const qs = new URLSearchParams(window.location.search);
    if (qs.get('preview') === '1') return;
    let live = true;
    void getAccess().then((tok) => {
      if (live && !tok) {
        router.replace('/login?next=/');
      }
    });
    return () => {
      live = false;
    };
  }, [pathname, standaloneAuth, router]);

  if (standaloneAuth) {
    return (
      <>
        <AudioBoot />
        <main className="sf-auth-standalone">{children}</main>
        <RouteCurtain />
      </>
    );
  }

  return (
    <>
      <a href="#sf-main-content" className="sf-skip-link">
        Skip to main content
      </a>
      <AudioBoot />
      <Nav />
      <ScrollProgress />
      <div className="sf-shell">
        <div id="sf-main-content" tabIndex={-1} className="sf-main-area">
          {children}
        </div>
        <Footer />
      </div>
      <RouteCurtain />
      <VoiceHapticHud />
    </>
  );
}
