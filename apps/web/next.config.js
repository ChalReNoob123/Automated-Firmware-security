/** @type {import('next').NextConfig} */
// Security headers at the web tier — the API sets its own via helmet middleware;
// previously the Next pages served ZERO CSP / nosniff / frame protections (found
// in the live security audit). connect-src includes the API origin because the
// browser calls it directly with credentials. Dev exceptions (unsafe-eval for
// the Turbopack runtime, ws:// for HMR) are noted and must be dropped for a
// hardened production allowlist — the API tier CSP stays strict already.
const API_ORIGIN = process.env.NEXT_PUBLIC_API_URL ?? 'http://localhost:4000';
const WS_ORIGIN = API_ORIGIN.replace(/^http/i, 'ws');

const scriptEval = process.env.NODE_ENV === 'production' ? '' : " 'unsafe-eval'";
const devConnectOrigins =
  process.env.NODE_ENV === 'production'
    ? ''
    : ' http://localhost:4000 http://localhost:4001 http://127.0.0.1:4000 http://127.0.0.1:4001 ws://localhost:4000 ws://localhost:4001 ws://127.0.0.1:4000 ws://127.0.0.1:4001 ws://localhost:3005 ws://127.0.0.1:3005 ws://localhost:3006 ws://127.0.0.1:3006';

const csp = [
  "default-src 'self'",
  `script-src 'self' 'unsafe-inline'${scriptEval} https://accounts.google.com/gsi/client`,
  "style-src 'self' 'unsafe-inline' https://accounts.google.com/gsi/style", // the design system styles elements inline
  "img-src 'self' data: blob: https://lh3.googleusercontent.com",
  `connect-src 'self' ${API_ORIGIN} ${WS_ORIGIN} https://accounts.google.com https://oauth2.googleapis.com${devConnectOrigins}`,
  "frame-src 'self' https://accounts.google.com",
  "font-src 'self' data:",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self' https://accounts.google.com",
  "frame-ancestors 'none'",
].join('; ');

const nextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  compress: true,
  async headers() {
    return [
      {
        source: '/devices/:path*',
        headers: [
          { key: 'Cache-Control', value: 'public, max-age=86400, stale-while-revalidate=604800' },
        ],
      },
      {
        source: '/:path*',
        headers: [
          { key: 'Content-Security-Policy', value: csp },
          { key: 'Cross-Origin-Opener-Policy', value: 'same-origin-allow-popups' },
          { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
          { key: 'Permissions-Policy', value: 'geolocation=(), microphone=(), camera=(), usb=(self), bluetooth=(self), identity-credentials-get=(self "https://accounts.google.com")' },
          { key: 'X-Content-Type-Options', value: 'nosniff' },
          { key: 'X-Frame-Options', value: 'DENY' },
          { key: 'X-Permitted-Cross-Domain-Policies', value: 'none' },
          { key: 'X-DNS-Prefetch-Control', value: 'off' },
          { key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains' },
        ],
      },
    ];
  },
};

module.exports = nextConfig;
