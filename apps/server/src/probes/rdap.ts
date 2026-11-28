import { COUNTRY_MAP } from '@ip-lens/shared';
import { fetchJson } from '../utils/http.ts';

export interface RdapResult {
  ok: boolean;
  countryCode: string | null;
  name: string | null;
  cidr: string | null;
  rir: string | null;
  latencyMs: number;
}

interface RdapEntity {
  vcardArray?: unknown[];
  entities?: RdapEntity[];
}

interface RdapResponse {
  country?: string;
  name?: string;
  handle?: string;
  startAddress?: string;
  endAddress?: string;
  cidr0_cidrs?: Array<{ v4prefix?: string; v6prefix?: string; length?: number }>;
  port43?: string;
  entities?: RdapEntity[];
}

function buildCountryNameToIsoMap(): Record<string, string> {
  const map: Record<string, string> = {};

  // 1. Dynamically populate all ISO 3166-1 alpha-2 country names via built-in Intl.DisplayNames
  if (typeof Intl !== 'undefined' && typeof Intl.DisplayNames === 'function') {
    const displayNames = new Intl.DisplayNames(['en'], { type: 'region' });
    for (let a = 65; a <= 90; a++) {
      for (let b = 65; b <= 90; b++) {
        const code = String.fromCharCode(a, b);
        try {
          const name = displayNames.of(code);
          if (name && name !== code && !/^Unknown Region$/i.test(name)) {
            map[name.toLowerCase()] = code;
          }
        } catch {
          // ignore invalid codes
        }
      }
    }
  }

  // 2. Include shared COUNTRY_MAP English names
  for (const [code, meta] of Object.entries(COUNTRY_MAP)) {
    map[meta.en.toLowerCase()] = code;
  }

  // 3. Common RIR / vCard official & informal aliases
  const aliases: Record<string, string> = {
    'united states': 'US',
    'united states of america': 'US',
    usa: 'US',
    'u.s.a.': 'US',
    'u.s.': 'US',
    uk: 'GB',
    'u.k.': 'GB',
    'great britain': 'GB',
    'united kingdom of great britain and northern ireland': 'GB',
    'korea, republic of': 'KR',
    'republic of korea': 'KR',
    'south korea': 'KR',
    'russian federation': 'RU',
    'czech republic': 'CZ',
    'viet nam': 'VN',
    'türkiye': 'TR',
    turkiye: 'TR',
    turkey: 'TR',
    uae: 'AE',
    'united arab emirates': 'AE',
    'hong kong': 'HK',
    'hong kong sar': 'HK',
    'hong kong sar china': 'HK',
    'hong kong special administrative region': 'HK',
    taiwan: 'TW',
    'taiwan, province of china': 'TW',
    macau: 'MO',
    macao: 'MO',
    'macao sar china': 'MO',
    "people's republic of china": 'CN',
    prc: 'CN',
    holland: 'NL',
    'the netherlands': 'NL',
    'iran, islamic republic of': 'IR',
    'venezuela, bolivarian republic of': 'VE',
    'bolivia, plurinational state of': 'BO',
    'moldova, republic of': 'MD',
    'tanzania, united republic of': 'TZ',
    'brunei darussalam': 'BN',
    "lao people's democratic republic": 'LA',
  };

  return { ...map, ...aliases };
}

const COUNTRY_NAME_TO_ISO = buildCountryNameToIsoMap();

export function normalizeCountryToken(raw: string): string | null {
  const cleaned = raw.trim().replace(/[.,]+$/, '');
  if (/^[A-Za-z]{2}$/.test(cleaned)) {
    const upper = cleaned.toUpperCase();
    // Map legacy UK token used occasionally in RIPE vCards to ISO GB
    return upper === 'UK' ? 'GB' : upper;
  }
  const mapped = COUNTRY_NAME_TO_ISO[cleaned.toLowerCase()];
  return mapped ?? null;
}

function extractCountryFromEntities(entities?: RdapEntity[]): string | null {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    const vcard = ent.vcardArray;
    if (Array.isArray(vcard) && Array.isArray(vcard[1])) {
      for (const prop of vcard[1]) {
        if (!Array.isArray(prop) || prop[0] !== 'adr') continue;
        // 1. Check `cc` parameter (RFC 8605)
        const params = prop[1];
        if (params && typeof params === 'object') {
          const cc = (params as Record<string, unknown>).cc;
          if (typeof cc === 'string') {
            const iso = normalizeCountryToken(cc);
            if (iso) return iso;
          }
          // 2. Check `label` multiline address (last line is typically country name)
          const label = (params as Record<string, unknown>).label;
          if (typeof label === 'string') {
            const lines = label
              .split(/\r?\n/)
              .map((l) => l.trim())
              .filter(Boolean);
            const last = lines[lines.length - 1];
            if (last) {
              const iso = normalizeCountryToken(last);
              if (iso) return iso;
            }
          }
        }
        // 3. Structured adr value: [pobox, ext, street, city, region, postal, country]
        const val = prop[3];
        if (Array.isArray(val) && typeof val[6] === 'string' && val[6].trim()) {
          const iso = normalizeCountryToken(val[6]);
          if (iso) return iso;
        }
      }
    }
    const nested = extractCountryFromEntities(ent.entities);
    if (nested) return nested;
  }
  return null;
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
    timeoutMs: 6500,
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

  const countryCode =
    (d.country ? normalizeCountryToken(d.country) : null) ??
    extractCountryFromEntities(d.entities);

  return {
    ok: true,
    countryCode,
    name: d.name ?? null,
    cidr,
    rir: detectRir(d.port43, d.handle),
    latencyMs: res.latencyMs,
  };
}
