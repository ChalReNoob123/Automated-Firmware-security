'use client';

/**
 * Root HTML fallback boundary when RootLayout, Nav, or AppShell throws.
 * Must render its own <html> and <body> per Next.js App Router contract.
 */
export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  return (
    <html lang="en">
      <body
        style={{
          margin: 0,
          minHeight: '100vh',
          background:
            'radial-gradient(ellipse 70% 55% at 50% 25%, rgba(34,211,238,0.14), transparent 70%), #020617',
          color: '#e2e8f0',
          fontFamily: "system-ui, -apple-system, 'Segoe UI', sans-serif",
          display: 'grid',
          placeItems: 'center',
          padding: 24,
        }}
      >
        <main
          style={{
            maxWidth: 520,
            width: '100%',
            padding: '32px 28px',
            borderRadius: 18,
            background: 'rgba(15, 23, 42, 0.88)',
            border: '1px solid rgba(56, 189, 248, 0.3)',
            boxShadow: '0 24px 70px rgba(2, 6, 23, 0.72)',
            textAlign: 'center',
          }}
        >
          <p
            style={{
              margin: '0 0 8px',
              fontSize: 11,
              letterSpacing: 3,
              color: '#22d3ee',
              fontFamily: 'ui-monospace, monospace',
            }}
          >
            SENTINELFORGE · RECOVERY MODE
          </p>
          <h1 style={{ margin: '0 0 10px', fontSize: 24, fontWeight: 700, color: '#f8fafc' }}>
            Application fault isolated
          </h1>
          <p style={{ margin: '0 0 22px', fontSize: 14, lineHeight: 1.6, color: '#94a3b8' }}>
            {error?.message || 'An unexpected runtime exception occurred. Your workspace state remains intact.'}
          </p>
          <div style={{ display: 'flex', gap: 12, justifyContent: 'center', flexWrap: 'wrap' }}>
            <button
              type="button"
              onClick={() => reset()}
              style={{
                padding: '10px 18px',
                borderRadius: 999,
                border: '1px solid rgba(34, 211, 238, 0.55)',
                background: 'linear-gradient(135deg, rgba(14,116,144,0.9), rgba(109,40,217,0.85))',
                color: '#f8fafc',
                fontWeight: 600,
                fontSize: 13,
                cursor: 'pointer',
              }}
            >
              Recover workspace
            </button>
            <a
              href="/login"
              style={{
                padding: '10px 18px',
                borderRadius: 999,
                border: '1px solid rgba(148, 163, 184, 0.3)',
                color: '#cbd5e1',
                textDecoration: 'none',
                fontWeight: 600,
                fontSize: 13,
              }}
            >
              Return to sign-in
            </a>
          </div>
        </main>
      </body>
    </html>
  );
}
