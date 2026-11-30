export interface TraceObservation {
  ip: string | null;
  country: string | null;
  colo: string | null;
  httpProtocol: string | null;
  tlsVersion: string | null;
}

export interface CloudflareEdgeInfo {
  source: 'worker' | 'trace';
  country: string | null;
  city?: string | null;
  region?: string | null;
  colo: string | null;
  asn?: number | null;
  asOrganization?: string | null;
  httpProtocol: string | null;
  tlsVersion: string | null;
  botScore: number | null;
}

export const TURNSTILE_ACTION = 'ip_lens_environment';
export type TurnstileResult = { status: 'passed' | 'failed' | 'unavailable' };

export const ASN_TRAFFIC_CACHE_SECONDS = 3600;
export type AsnTrafficResult =
  | { status: 'unconfigured' | 'unavailable' }
  | { status: 'ok'; human: number; automated: number; startTime: string | null; endTime: string | null };

export function normalizeTrafficAsn(value: string): string | null {
  const asn = /^(?:AS)?([1-9][0-9]{0,9})$/i.exec(value.trim())?.[1];
  return asn && Number(asn) <= 4_294_967_295 ? asn : null;
}

export function canonicalIp(value: string): string | null {
  const parts = value.split('.');
  if (parts.length === 4 && parts.every((part) => /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255)) {
    return value;
  }
  if (!value.includes(':') || !/^[0-9a-f:.]+$/i.test(value)) return null;
  try {
    const ip = new URL(`http://[${value}]/`).hostname.slice(1, -1);
    const mapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (!mapped) return ip;
    const high = parseInt(mapped[1]!, 16);
    const low = parseInt(mapped[2]!, 16);
    return [high >> 8, high & 255, low >> 8, low & 255].join('.');
  } catch {
    return null;
  }
}

export function parseCloudflareTrace(trace: string, hostname: string): TraceObservation | null {
  const fields = new Map(trace.trim().split(/\r?\n/).flatMap((line) => {
    const index = line.indexOf('=');
    return index > 0 ? [[line.slice(0, index), line.slice(index + 1)] as const] : [];
  }));
  if (fields.get('h')?.toLowerCase() !== hostname.toLowerCase()) return null;
  const country = fields.get('loc') ?? '';
  const colo = fields.get('colo') ?? '';
  const http = fields.get('http') ?? '';
  const tls = fields.get('tls') ?? '';
  const result = {
    ip: canonicalIp(fields.get('ip') ?? ''),
    country: /^[A-Z]{2}$/.test(country) && country !== 'XX' ? country : null,
    colo: /^[A-Z]{3}$/.test(colo) ? colo : null,
    httpProtocol: /^http\/\d(?:\.\d)?$/i.test(http) ? http : null,
    tlsVersion: /^TLSv\d(?:\.\d)?$/i.test(tls) ? tls : null,
  };
  return Object.values(result).some(Boolean) ? result : null;
}
