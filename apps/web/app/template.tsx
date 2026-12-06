import type { ReactNode } from 'react';

// Route transition: lightweight CSS fade/rise frame that keeps SSR and client
// DOM identical with zero inline transform/blur hydration race conditions.
export default function Template({ children }: { children: ReactNode }) {
  return <div className="sf-fade-in">{children}</div>;
}
