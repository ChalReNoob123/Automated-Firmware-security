import HeroClient from './HeroClient';
import Showcase from './Showcase';
import ProveSection from './ProveSection';
import { HydrationBoundary } from './components/HydrationBoundary';

export default function Page() {
  // template.tsx already wraps every route in `.sf-fade-in`; a second nested
  // wrapper doubled the page-enter fade and its compositor layer on the landing.
  return (
    <>
      <HydrationBoundary id="landing-hero" priority="critical">
        <HeroClient />
      </HydrationBoundary>
      <HydrationBoundary id="landing-showcase" priority="above-fold">
        <Showcase />
      </HydrationBoundary>
      {/* round-17: the closing headline is a scroll-scrubbed weight wave */}
      <HydrationBoundary id="landing-prove" priority="viewport">
        <ProveSection />
      </HydrationBoundary>
    </>
  );
}
