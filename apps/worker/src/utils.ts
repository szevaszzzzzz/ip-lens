import type { RequestMeta } from '@ip-lens/shared';

export function normalizeIp(raw: string | null | undefined): string {
  if (!raw) return '';
  let ip = raw.trim();
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    if (isValidIpv4(v4)) ip = v4;
  }
  const pct = ip.indexOf('%');
  if (pct !== -1) ip = ip.slice(0, pct);
  return ip;
}

export function isValidIpv4(ip: string): boolean {
  const parts = ip.split('.');
  if (parts.length !== 4) return false;
  return parts.every((p) => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = Number(p);
    return n >= 0 && n <= 255 && String(n) === p;
  });
}

export function isValidIpv6(ip: string): boolean {
  if (!ip.includes(':') || ip.length > 45) return false;
  if ((ip.match(/::/g) ?? []).length > 1) return false;
  const normalized = ip.toLowerCase();
  return /^[0-9a-f:.]+$/.test(normalized);
}

export function getIpVersion(raw: string): 0 | 4 | 6 {
  const ip = normalizeIp(raw);
  if (isValidIpv4(ip)) return 4;
  if (isValidIpv6(ip)) return 6;
  return 0;
}

export function isPrivateOrReservedIp(raw: string): boolean {
  const ip = normalizeIp(raw);
  const ver = getIpVersion(ip);
  if (ver === 0) return true;

  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    const a = parts[0] ?? 0;
    const b = parts[1] ?? 0;
    const c = parts[2] ?? 0;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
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

export function extractRequestMeta(request: Request): RequestMeta {
  const headers = request.headers;
  const proxyHeaders: Record<string, string> = {};
  for (const key of SUSPECT_HEADERS) {
    const val = headers.get(key);
    if (val !== null) proxyHeaders[key] = val;
  }

  const cfIp = normalizeIp(headers.get('cf-connecting-ip') ?? headers.get('true-client-ip'));
  const xReal = normalizeIp(headers.get('x-real-ip'));
  const xffRaw = headers.get('x-forwarded-for') ?? '';
  const forwardedChain = xffRaw
    ? xffRaw
        .split(',')
        .map((s) => normalizeIp(s))
        .filter(Boolean)
    : [];

  const clientIp =
    (getIpVersion(cfIp) !== 0 ? cfIp : '') ||
    (getIpVersion(xReal) !== 0 ? xReal : '') ||
    (forwardedChain[0] && getIpVersion(forwardedChain[0]) !== 0 ? forwardedChain[0] : '') ||
    '127.0.0.1';

  const hasProxyHeaderLeak = Boolean(
    headers.get('via') ||
      headers.get('forwarded') ||
      headers.get('proxy-connection') ||
      forwardedChain.length > 1
  );

  return {
    clientIp,
    remoteIp: clientIp,
    hasProxyHeaderLeak,
    proxyHeaders,
    forwardedChain,
    ja3: headers.get('x-ja3-hash'),
    ja4: headers.get('x-ja4-hash'),
    acceptLanguage: headers.get('accept-language') ?? '',
    userAgent: headers.get('user-agent') ?? '',
  };
}

export function randomHexId(bytes = 5): string {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map((b) => b.toString(16).padStart(2, '0')).join('');
}

export interface TimedJsonResult<T = unknown> {
  ok: boolean;
  status: number;
  latencyMs: number;
  data: T | null;
  error: string | null;
}

export async function fetchJson<T = unknown>(
  url: string,
  options: { timeoutMs?: number; headers?: Record<string, string> } = {}
): Promise<TimedJsonResult<T>> {
  const { timeoutMs = 5500, headers = {} } = options;
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: {
        'User-Agent': 'IP-Lens/1.0 (+https://workers.dev)',
        Accept: 'application/json',
        ...headers,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Date.now() - start;
    if (!res.ok) {
      return { ok: false, status: res.status, latencyMs, data: null, error: `HTTP ${res.status}` };
    }
    const data = (await res.json()) as T;
    return { ok: true, status: res.status, latencyMs, data, error: null };
  } catch (err) {
    const e = err as Error;
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - start,
      data: null,
      error: e?.name === 'TimeoutError' || e?.name === 'AbortError' ? 'timeout' : (e?.message ?? 'network_error'),
    };
  }
}
