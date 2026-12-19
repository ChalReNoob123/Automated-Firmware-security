import HeroClient from './HeroClient';
import Showcase from './Showcase';
import ProveSection from './ProveSection';

export default function Page() {
  // template.tsx already wraps every route in `.sf-fade-in`; a second nested
  // wrapper doubled the page-enter fade and its compositor layer on the landing.
  return (
    <>
      <HeroClient />
      <Showcase />
      {/* round-17: the closing headline is a scroll-scrubbed weight wave */}
      <ProveSection />
    </>
  );
}
