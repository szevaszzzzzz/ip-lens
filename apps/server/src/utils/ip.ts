import net from 'node:net';
import type { FastifyRequest } from 'fastify';
import type { RequestMeta } from '@ip-lens/shared';

export function normalizeIp(raw: string | null | undefined): string {
  if (!raw) return '';
  let ip = raw.trim();
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    if (net.isIPv4(v4)) ip = v4;
  }
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct);
  return ip;
}

export function getIpVersion(raw: string): 0 | 4 | 6 {
  return net.isIP(normalizeIp(raw)) as 0 | 4 | 6;
}

export function isPrivateOrReservedIp(raw: string): boolean {
  const ip = normalizeIp(raw);
  const ver = net.isIP(ip);
  if (ver === 0) return true;

  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    const c = parts[2] ?? 0;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a === 169 && b === 254) return true; // Link-local
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true;
    return false;
  }

  const lower = ip.toLowerCase();
  if (lower === '::' || lower === '::1') return true;
  if (lower.startsWith('fc') || lower.startsWith('fd')) return true;
  if (/^fe[89ab]/.test(lower)) return true;
  if (lower.startsWith('ff')) return true;
  if (lower.startsWith('2001:db8:')) return true;
  return false;
}

export function reverseIpv4(ip: string): string {
  return ip.split('.').reverse().join('.');
}

const SUSPECT_HEADERS = [
  'cf-connecting-ip',
  'true-client-ip',
  'x-real-ip',
  'x-forwarded-for',
  'x-forwarded-proto',
  'x-client-ip',
  'forwarded',
  'via',
  'x-proxy-id',
  'proxy-connection',
  'x-ja3-hash',
  'x-ja4-hash',
  'cf-ipcountry',
] as const;

export function extractRequestMeta(req: FastifyRequest, trustProxy: boolean): RequestMeta {
  const headers = req.headers;
  const remoteIp = normalizeIp(req.socket.remoteAddress ?? req.ip);

  const proxyHeaders: Record<string, string> = {};
  for (const key of SUSPECT_HEADERS) {
    const val = headers[key];
    if (val !== undefined) {
      proxyHeaders[key] = Array.isArray(val) ? val.join(', ') : String(val);
    }
  }

  let clientIp = remoteIp;
  if (trustProxy) {
    const cf = headers['cf-connecting-ip'] ?? headers['true-client-ip'];
    const real = headers['x-real-ip'];
    const xff = headers['x-forwarded-for'];
    if (cf && net.isIP(normalizeIp(String(cf)))) {
      clientIp = normalizeIp(String(cf));
    } else if (real && net.isIP(normalizeIp(String(real)))) {
      clientIp = normalizeIp(String(real));
    } else if (xff) {
      const first = normalizeIp(String(xff).split(',')[0]);
      if (net.isIP(first)) clientIp = first;
    }
  }

  const forwardedChain = headers['x-forwarded-for']
    ? String(headers['x-forwarded-for'])
        .split(',')
        .map((s) => normalizeIp(s))
        .filter(Boolean)
    : [];

  const hasProxyHeaderLeak = Boolean(
    headers['via'] ||
      headers['forwarded'] ||
      headers['proxy-connection'] ||
      forwardedChain.length > 1
  );

  return {
    clientIp,
    remoteIp,
    hasProxyHeaderLeak,
    proxyHeaders,
    forwardedChain,
    ja3: headers['x-ja3-hash'] ? String(headers['x-ja3-hash']) : null,
    ja4: headers['x-ja4-hash'] ? String(headers['x-ja4-hash']) : null,
    acceptLanguage: String(headers['accept-language'] ?? ''),
    userAgent: String(headers['user-agent'] ?? ''),
  };
}
