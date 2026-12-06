import logger from '../utils/logger.js';
import dotenv from 'dotenv';

dotenv.config();

const VT_API_KEY = process.env.VT_API_KEY || '';
const OTX_API_KEY = process.env.OTX_API_KEY || '';

const VT_ORIGIN = 'https://www.virustotal.com';
const OTX_ORIGIN = 'https://otx.alienvault.com';

const HASH_RE = /^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$/;
const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
const DOMAIN_RE = /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z]{2,})+$/;

function isPrivateOrReservedIpv4(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a >= 224) return true;
  return false;
}

function assertSafeTargetUrl(rawUrl) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error('Invalid URL indicator');
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Unsupported URL protocol');
  }
  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.internal')) {
    throw new Error('Blocked internal URL host');
  }
  if (IPV4_RE.test(host) && isPrivateOrReservedIpv4(host)) {
    throw new Error('Blocked private IP URL host');
  }
  return parsed.toString();
}

export const detectIndicatorType = (value) => {
  const q = String(value || '').trim();
  if (HASH_RE.test(q)) return 'hash';
  if (IPV4_RE.test(q)) return 'ip';
  if (DOMAIN_RE.test(q)) return 'domain';
  if (/^https?:\/\/[^\s/$.?#].[^\s]*$/i.test(q)) return 'url';
  return 'unknown';
};

export const queryVirusTotal = async (indicator, explicitType) => {
  const q = String(indicator || '').trim();
  const type = explicitType || detectIndicatorType(q);
  if (!VT_API_KEY) throw new Error('VT_API_KEY not configured');

  let pathName;
  if (type === 'hash') {
    if (!HASH_RE.test(q)) throw new Error('Invalid hash indicator');
    pathName = `/api/v3/files/${encodeURIComponent(q)}`;
  } else if (type === 'ip') {
    if (!IPV4_RE.test(q) || isPrivateOrReservedIpv4(q)) throw new Error('Invalid or private IP indicator');
    pathName = `/api/v3/ip_addresses/${encodeURIComponent(q)}`;
  } else if (type === 'domain') {
    if (!DOMAIN_RE.test(q)) throw new Error('Invalid domain indicator');
    pathName = `/api/v3/domains/${encodeURIComponent(q)}`;
  } else if (type === 'url') {
    const safeUrl = assertSafeTargetUrl(q);
    const submitUrl = new URL('/api/v3/urls', VT_ORIGIN);
    const submit = await fetch(submitUrl.toString(), {
      method: 'POST',
      signal: AbortSignal.timeout(10_000),
      headers: {
        'x-apikey': VT_API_KEY,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: new URLSearchParams({ url: safeUrl }),
    });
    return await submit.json();
  } else {
    throw new Error('Invalid indicator type');
  }

  const targetUrl = new URL(pathName, VT_ORIGIN);
  if (targetUrl.origin !== VT_ORIGIN) throw new Error('Invalid VirusTotal target URL');
  const r = await fetch(targetUrl.toString(), {
    signal: AbortSignal.timeout(10_000),
    headers: { 'x-apikey': VT_API_KEY },
  });
  return await r.json();
};

export const queryOTX = async (ip) => {
  if (!OTX_API_KEY) throw new Error('OTX_API_KEY not configured');
  const q = String(ip || '').trim();
  if (!IPV4_RE.test(q) || isPrivateOrReservedIpv4(q)) {
    throw new Error('Invalid or private IPv4 indicator');
  }
  const targetUrl = new URL(`/api/v1/indicators/IPv4/${encodeURIComponent(q)}/general`, OTX_ORIGIN);
  if (targetUrl.origin !== OTX_ORIGIN) throw new Error('Invalid OTX target URL');
  const r = await fetch(targetUrl.toString(), {
    signal: AbortSignal.timeout(10_000),
    headers: { 'X-OTX-API-KEY': OTX_API_KEY },
  });
  return await r.json();
};
