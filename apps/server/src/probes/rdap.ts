import { fetchJson } from '../utils/http.ts';

export interface RdapResult {
  ok: boolean;
  countryCode: string | null;
  name: string | null;
  cidr: string | null;
  rir: string | null;
  latencyMs: number;
}

interface RdapResponse {
  country?: string;
  name?: string;
  handle?: string;
  startAddress?: string;
  endAddress?: string;
  cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
  port43?: string;
}

function detectRir(port43?: string, handle?: string): string | null {
  const s = `${port43 ?? ''} ${handle ?? ''}`.toLowerCase();
  if (s.includes('arin')) return 'ARIN';
  if (s.includes('ripe')) return 'RIPE NCC';
  if (s.includes('apnic')) return 'APNIC';
  if (s.includes('lacnic')) return 'LACNIC';
  if (s.includes('afrinic')) return 'AFRINIC';
  return null;
}

export async function probeRdap(ip: string): Promise<RdapResult> {
  const res = await fetchJson<RdapResponse>(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
    timeoutMs: 3500,
    headers: { Accept: 'application/rdap+json, application/json' },
  });

  if (!res.ok || !res.data) {
    return {
      ok: false,
      countryCode: null,
      name: null,
      cidr: null,
      rir: null,
      latencyMs: res.latencyMs,
    };
  }

  const d = res.data;
  const cidrObj = d.cidr0_cidrs?.[0];
  const prefix = cidrObj?.v4prefix ?? cidrObj?.v6prefix;
  const cidr =
    prefix && cidrObj?.length !== undefined
      ? `${prefix}/${cidrObj.length}`
      : d.startAddress && d.endAddress
        ? `${d.startAddress} - ${d.endAddress}`
        : null;

  return {
    ok: true,
    countryCode: d.country ? d.country.toUpperCase().trim() : null,
    name: d.name ?? null,
    cidr,
    rir: detectRir(d.port43, d.handle),
    latencyMs: res.latencyMs,
  };
}
