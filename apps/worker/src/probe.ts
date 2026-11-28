import {
  buildDeveloperVerdict,
  classifyIspCategory,
  computePuritySummary,
  COUNTRY_MAP,
  countryNameZh,
  evaluateAiStability,
  scoreToRiskLevel,
  type BasicInfo,
  type DnsblSummary,
  type GeoCompareItem,
  type IspSourceRow,
  type ProbeReport,
  type RequestMeta,
  type RiskFlagEvidence,
  type RiskFlags,
  type RiskSourceRow,
  type ServiceUnlockItem,
} from '@ip-lens/shared';
import { probeDnsblDoh, probeRdnsDoh } from './dnsbl.ts';
import type { WorkerEnv, WorkerExecutionContext } from './types.ts';
import { fetchJson, getIpVersion } from './utils.ts';

// --- RDAP with global ISO country name normalization ---
interface RdapResult {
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
          // ignore
        }
      }
    }
  }
  for (const [code, meta] of Object.entries(COUNTRY_MAP)) {
    map[meta.en.toLowerCase()] = code;
  }
  return {
    ...map,
    'united states': 'US',
    'united states of america': 'US',
    usa: 'US',
    uk: 'GB',
    'great britain': 'GB',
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
    'hong kong': 'HK',
    'hong kong sar': 'HK',
    taiwan: 'TW',
    'taiwan, province of china': 'TW',
    macau: 'MO',
    macao: 'MO',
    "people's republic of china": 'CN',
    holland: 'NL',
  };
}

const COUNTRY_NAME_TO_ISO = buildCountryNameToIsoMap();

function normalizeCountryToken(raw: string): string | null {
  const cleaned = raw.trim().replace(/[.,]+$/, '');
  if (/^[A-Za-z]{2}$/.test(cleaned)) {
    const upper = cleaned.toUpperCase();
    return upper === 'UK' ? 'GB' : upper;
  }
  return COUNTRY_NAME_TO_ISO[cleaned.toLowerCase()] ?? null;
}

function extractCountryFromEntities(entities?: RdapEntity[]): string | null {
  if (!Array.isArray(entities)) return null;
  for (const ent of entities) {
    const vcard = ent.vcardArray;
    if (Array.isArray(vcard) && Array.isArray(vcard[1])) {
      for (const prop of vcard[1]) {
        if (!Array.isArray(prop) || prop[0] !== 'adr') continue;
        const params = prop[1];
        if (params && typeof params === 'object') {
          const cc = (params as Record<string, unknown>).cc;
          if (typeof cc === 'string') {
            const iso = normalizeCountryToken(cc);
            if (iso) return iso;
          }
          const label = (params as Record<string, unknown>).label;
          if (typeof label === 'string') {
            const lines = label.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
            const last = lines[lines.length - 1];
            if (last) {
              const iso = normalizeCountryToken(last);
              if (iso) return iso;
            }
          }
        }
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

async function probeRdap(ip: string): Promise<RdapResult> {
  const res = await fetchJson<RdapResponse>(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
    timeoutMs: 6500,
    headers: { Accept: 'application/rdap+json, application/json' },
  });
  if (!res.ok || !res.data) {
    return { ok: false, countryCode: null, name: null, cidr: null, rir: null, latencyMs: res.latencyMs };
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
    (d.country ? normalizeCountryToken(d.country) : null) ?? extractCountryFromEntities(d.entities);
  return {
    ok: true,
    countryCode,
    name: d.name ?? null,
    cidr,
    rir: detectRir(d.port43, d.handle),
    latencyMs: res.latencyMs,
  };
}

// --- Multi-source provider probe with consensus & commercial priority ---
interface ProviderBundle {
  geoItems: GeoCompareItem[];
  ispMatrix: IspSourceRow[];
  riskScores: RiskSourceRow[];
  riskFlags: RiskFlags;
  riskFlagEvidence: RiskFlagEvidence;
  bestAsn: string | null;
  bestOrg: string | null;
  bestCoords: { lat: number; lon: number } | null;
  bestTimezone: string | null;
  bestRegion: string | null;
  bestCity: string | null;
}

interface GeoCandidate {
  asn: string | null;
  org: string | null;
  coords: { lat: number; lon: number } | null;
  timezone: string | null;
  region: string | null;
  city: string | null;
}

type FlagKey = keyof RiskFlags;
const ALL_FLAG_KEYS: FlagKey[] = ['proxy', 'vpn', 'tor', 'datacenter', 'relay', 'crawler', 'abuser', 'bogon'];
const DETERMINISTIC_FLAGS = new Set<FlagKey>(['tor', 'bogon']);

function parseAbuserRatio(raw?: string): number | null {
  if (!raw) return null;
  const match = raw.match(/([\d.]+)/);
  if (!match) return null;
  const val = Number.parseFloat(match[1] ?? '');
  if (!Number.isFinite(val)) return null;
  if (val <= 1) return Math.round(val * 100);
  return Math.min(100, Math.round(val));
}

async function probeAllProviders(ip: string, env: WorkerEnv): Promise<ProviderBundle> {
  const ipEncoded = encodeURIComponent(ip);
  const timeoutMs = 6500;

  const [ipapiRes, ipinfoRes, ipwhoRes, abuseRes, ip2locRes, ipdataRes, ipregRes, dbipRes, scamRes] =
    await Promise.all([
      fetchJson<Record<string, any>>(
        env.IPAPI_IS_API_KEY
          ? `https://api.ipapi.is/?q=${ipEncoded}&key=${encodeURIComponent(env.IPAPI_IS_API_KEY)}`
          : `https://api.ipapi.is/?q=${ipEncoded}`,
        { timeoutMs }
      ),
      fetchJson<Record<string, any>>(
        env.IPINFO_TOKEN
          ? `https://ipinfo.io/${ipEncoded}/json?token=${encodeURIComponent(env.IPINFO_TOKEN)}`
          : `https://ipinfo.io/${ipEncoded}/json`,
        { timeoutMs }
      ),
      fetchJson<Record<string, any>>(`https://ipwho.is/${ipEncoded}`, { timeoutMs }),
      env.ABUSEIPDB_API_KEY
        ? fetchJson<Record<string, any>>(
            `https://api.abuseipdb.com/api/v2/check?ipAddress=${ipEncoded}&maxAgeInDays=90`,
            { timeoutMs, headers: { Key: env.ABUSEIPDB_API_KEY } }
          )
        : Promise.resolve(null),
      env.IP2LOCATION_API_KEY
        ? fetchJson<Record<string, any>>(
            `https://api.ip2location.io/?key=${encodeURIComponent(env.IP2LOCATION_API_KEY)}&ip=${ipEncoded}`,
            { timeoutMs }
          )
        : Promise.resolve(null),
      env.IPDATA_API_KEY
        ? fetchJson<Record<string, any>>(
            `https://api.ipdata.co/${ipEncoded}?api-key=${encodeURIComponent(env.IPDATA_API_KEY)}`,
            { timeoutMs }
          )
        : Promise.resolve(null),
      env.IPREGISTRY_API_KEY
        ? fetchJson<Record<string, any>>(
            `https://api.ipregistry.co/${ipEncoded}?key=${encodeURIComponent(env.IPREGISTRY_API_KEY)}`,
            { timeoutMs }
          )
        : Promise.resolve(null),
      fetchJson<Record<string, any>>(
        env.DBIP_API_KEY
          ? `https://api.db-ip.com/v2/${encodeURIComponent(env.DBIP_API_KEY)}/${ipEncoded}`
          : `https://api.db-ip.com/v2/free/${ipEncoded}`,
        { timeoutMs }
      ),
      env.SCAMALYTICS_API_KEY && env.SCAMALYTICS_USER
        ? fetchJson<Record<string, any>>(
            `https://api11.scamalytics.com/${encodeURIComponent(env.SCAMALYTICS_USER)}/?key=${encodeURIComponent(env.SCAMALYTICS_API_KEY)}&ip=${ipEncoded}`,
            { timeoutMs }
          )
        : Promise.resolve(null),
    ]);

  const geoItems: GeoCompareItem[] = [];
  const votes: Record<FlagKey, Array<{ source: string; value: boolean }>> = {
    proxy: [],
    vpn: [],
    tor: [],
    datacenter: [],
    relay: [],
    crawler: [],
    abuser: [],
    bogon: [],
  };
  const recordVote = (key: FlagKey, source: string, value: boolean | undefined) => {
    if (value === undefined) return;
    votes[key].push({ source, value });
  };
  const candidates: Partial<Record<string, GeoCandidate>> = {};

  const ipapi = ipapiRes.ok && ipapiRes.data && !ipapiRes.data.error ? ipapiRes.data : null;
  if (ipapi) {
    const cc = ipapi.location?.country_code?.toUpperCase() ?? null;
    const asnStr = ipapi.asn?.asn ? `AS${ipapi.asn.asn}` : null;
    const orgStr = ipapi.asn?.org ?? ipapi.company?.name ?? null;
    geoItems.push({
      source: 'ipapi',
      countryCode: cc,
      country: countryNameZh(cc, ipapi.location?.country ?? '-'),
      region: ipapi.location?.state ?? null,
      city: ipapi.location?.city ?? null,
      asn: asnStr,
      org: orgStr,
      latencyMs: ipapiRes.latencyMs,
      status: 'ok',
    });
    candidates.ipapi = {
      asn: asnStr,
      org: orgStr,
      coords:
        ipapi.location?.latitude !== undefined && ipapi.location?.longitude !== undefined
          ? { lat: ipapi.location.latitude, lon: ipapi.location.longitude }
          : null,
      timezone: ipapi.location?.timezone ?? null,
      region: ipapi.location?.state ?? null,
      city: ipapi.location?.city ?? null,
    };
    recordVote('proxy', 'ipapi', ipapi.is_proxy);
    recordVote('vpn', 'ipapi', ipapi.is_vpn);
    recordVote('tor', 'ipapi', ipapi.is_tor);
    recordVote('datacenter', 'ipapi', ipapi.is_datacenter);
    recordVote('crawler', 'ipapi', ipapi.is_crawler);
    recordVote('abuser', 'ipapi', ipapi.is_abuser);
    recordVote('bogon', 'ipapi', ipapi.is_bogon);
  } else {
    geoItems.push({
      source: 'ipapi',
      countryCode: null,
      country: null,
      region: null,
      city: null,
      asn: null,
      org: null,
      latencyMs: ipapiRes.latencyMs,
      status: 'error',
    });
  }

  const ipinfo = ipinfoRes.ok ? ipinfoRes.data : null;
  if (ipinfo && ipinfo.country) {
    const cc = String(ipinfo.country).toUpperCase();
    let asnStr: string | null = ipinfo.asn?.asn ?? null;
    let orgStr: string | null = ipinfo.asn?.name ?? ipinfo.company?.name ?? null;
    if (!asnStr && ipinfo.org) {
      const m = String(ipinfo.org).match(/^(AS\d+)\s*(.*)$/i);
      if (m) {
        asnStr = m[1]?.toUpperCase() ?? null;
        orgStr = orgStr ?? (m[2]?.trim() || null);
      } else {
        orgStr = orgStr ?? String(ipinfo.org);
      }
    }
    let coords: { lat: number; lon: number } | null = null;
    if (ipinfo.loc) {
      const [latS, lonS] = String(ipinfo.loc).split(',');
      const lat = Number(latS);
      const lon = Number(lonS);
      if (Number.isFinite(lat) && Number.isFinite(lon)) coords = { lat, lon };
    }
    geoItems.push({
      source: 'IPinfo',
      countryCode: cc,
      country: countryNameZh(cc),
      region: ipinfo.region ?? null,
      city: ipinfo.city ?? null,
      asn: asnStr,
      org: orgStr,
      latencyMs: ipinfoRes.latencyMs,
      status: 'ok',
    });
    candidates.ipinfo = {
      asn: asnStr,
      org: orgStr,
      coords,
      timezone: ipinfo.timezone ?? null,
      region: ipinfo.region ?? null,
      city: ipinfo.city ?? null,
    };
    if (ipinfo.privacy) {
      recordVote('vpn', 'IPinfo', ipinfo.privacy.vpn);
      recordVote('proxy', 'IPinfo', ipinfo.privacy.proxy);
      recordVote('tor', 'IPinfo', ipinfo.privacy.tor);
      recordVote('relay', 'IPinfo', ipinfo.privacy.relay);
      recordVote('datacenter', 'IPinfo', ipinfo.privacy.hosting);
    }
  } else {
    geoItems.push({
      source: 'IPinfo',
      countryCode: null,
      country: null,
      region: null,
      city: null,
      asn: null,
      org: null,
      latencyMs: ipinfoRes.latencyMs,
      status: 'error',
    });
  }

  const ipwho = ipwhoRes.ok && ipwhoRes.data?.success !== false ? ipwhoRes.data : null;
  if (ipwho && ipwho.country_code) {
    const cc = String(ipwho.country_code).toUpperCase();
    const asnStr = ipwho.connection?.asn ? `AS${ipwho.connection.asn}` : null;
    const orgStr = ipwho.connection?.org ?? ipwho.connection?.isp ?? null;
    geoItems.push({
      source: 'ipwho.is',
      countryCode: cc,
      country: countryNameZh(cc, ipwho.country ?? '-'),
      region: ipwho.region ?? null,
      city: ipwho.city ?? null,
      asn: asnStr,
      org: orgStr,
      latencyMs: ipwhoRes.latencyMs,
      status: 'ok',
    });
    candidates.ipwho = {
      asn: asnStr,
      org: orgStr,
      coords:
        ipwho.latitude !== undefined && ipwho.longitude !== undefined
          ? { lat: ipwho.latitude, lon: ipwho.longitude }
          : null,
      timezone: ipwho.timezone?.id ?? null,
      region: ipwho.region ?? null,
      city: ipwho.city ?? null,
    };
  }

  const dbip = dbipRes.ok ? dbipRes.data : null;
  if (dbip && dbip.countryCode) {
    const cc = String(dbip.countryCode).toUpperCase();
    geoItems.push({
      source: 'DB-IP',
      countryCode: cc,
      country: countryNameZh(cc, dbip.countryName ?? '-'),
      region: dbip.stateProv ?? null,
      city: dbip.city ?? null,
      asn: null,
      org: null,
      latencyMs: dbipRes.latencyMs,
      status: 'ok',
    });
  }

  const ip2loc = ip2locRes?.ok ? ip2locRes.data : null;
  if (ip2loc && ip2loc.country_code) {
    const cc = String(ip2loc.country_code).toUpperCase();
    const asnStr = ip2loc.asn ? `AS${ip2loc.asn}` : null;
    const orgStr = ip2loc.as ?? null;
    geoItems.push({
      source: 'IP2Location',
      countryCode: cc,
      country: countryNameZh(cc, ip2loc.country_name ?? '-'),
      region: ip2loc.region_name ?? null,
      city: ip2loc.city_name ?? null,
      asn: asnStr,
      org: orgStr,
      latencyMs: ip2locRes?.latencyMs ?? null,
      status: 'ok',
    });
    candidates.ip2loc = {
      asn: asnStr,
      org: orgStr,
      coords:
        ip2loc.latitude !== undefined && ip2loc.longitude !== undefined
          ? { lat: ip2loc.latitude, lon: ip2loc.longitude }
          : null,
      timezone: null,
      region: ip2loc.region_name ?? null,
      city: ip2loc.city_name ?? null,
    };
    recordVote('proxy', 'IP2Location', ip2loc.is_proxy ?? ip2loc.proxy?.is_public_proxy);
    recordVote('vpn', 'IP2Location', ip2loc.proxy?.is_vpn);
    recordVote('tor', 'IP2Location', ip2loc.proxy?.is_tor);
    recordVote('datacenter', 'IP2Location', ip2loc.proxy?.is_data_center);
    recordVote('crawler', 'IP2Location', ip2loc.proxy?.is_web_crawler);
  }

  const ipdata = ipdataRes?.ok ? ipdataRes.data : null;
  if (ipdata) {
    if (ipdata.country_code) {
      const cc = String(ipdata.country_code).toUpperCase();
      geoItems.push({
        source: 'ipdata',
        countryCode: cc,
        country: countryNameZh(cc, ipdata.country_name ?? '-'),
        region: ipdata.region ?? null,
        city: ipdata.city ?? null,
        asn: ipdata.asn?.asn ?? null,
        org: ipdata.asn?.name ?? null,
        latencyMs: ipdataRes?.latencyMs ?? null,
        status: 'ok',
      });
      candidates.ipdata = {
        asn: ipdata.asn?.asn ?? null,
        org: ipdata.asn?.name ?? null,
        coords:
          ipdata.latitude !== undefined && ipdata.longitude !== undefined
            ? { lat: ipdata.latitude, lon: ipdata.longitude }
            : null,
        timezone: ipdata.time_zone?.name ?? null,
        region: ipdata.region ?? null,
        city: ipdata.city ?? null,
      };
    }
    if (ipdata.threat) {
      recordVote('tor', 'ipdata', ipdata.threat.is_tor);
      recordVote('vpn', 'ipdata', ipdata.threat.is_vpn);
      recordVote('relay', 'ipdata', ipdata.threat.is_icloud_relay);
      recordVote('proxy', 'ipdata', ipdata.threat.is_proxy);
      recordVote('datacenter', 'ipdata', ipdata.threat.is_datacenter);
      if (
        ipdata.threat.is_known_abuser !== undefined ||
        ipdata.threat.is_known_attacker !== undefined ||
        ipdata.threat.is_threat !== undefined
      ) {
        recordVote(
          'abuser',
          'ipdata',
          Boolean(
            ipdata.threat.is_known_abuser ||
              ipdata.threat.is_known_attacker ||
              ipdata.threat.is_threat
          )
        );
      }
      recordVote('bogon', 'ipdata', ipdata.threat.is_bogon);
    }
  }

  const ipreg = ipregRes?.ok ? ipregRes.data : null;
  if (ipreg) {
    const cc = ipreg.location?.country?.code?.toUpperCase() ?? null;
    if (cc) {
      const asnStr = ipreg.connection?.asn ? `AS${ipreg.connection.asn}` : null;
      const orgStr = ipreg.connection?.organization ?? ipreg.company?.name ?? null;
      geoItems.push({
        source: 'Ipregistry',
        countryCode: cc,
        country: countryNameZh(cc, ipreg.location?.country?.name ?? '-'),
        region: ipreg.location?.region?.name ?? null,
        city: ipreg.location?.city ?? null,
        asn: asnStr,
        org: orgStr,
        latencyMs: ipregRes?.latencyMs ?? null,
        status: 'ok',
      });
      candidates.ipreg = {
        asn: asnStr,
        org: orgStr,
        coords:
          ipreg.location?.latitude !== undefined && ipreg.location?.longitude !== undefined
            ? { lat: ipreg.location.latitude, lon: ipreg.location.longitude }
            : null,
        timezone: ipreg.time_zone?.id ?? null,
        region: ipreg.location?.region?.name ?? null,
        city: ipreg.location?.city ?? null,
      };
    }
    if (ipreg.security) {
      recordVote('abuser', 'Ipregistry', ipreg.security.is_abuser);
      recordVote('bogon', 'Ipregistry', ipreg.security.is_bogon);
      recordVote('datacenter', 'Ipregistry', ipreg.security.is_cloud_provider);
      recordVote('proxy', 'Ipregistry', ipreg.security.is_proxy);
      recordVote('relay', 'Ipregistry', ipreg.security.is_relay);
      recordVote('tor', 'Ipregistry', ipreg.security.is_tor);
      recordVote('vpn', 'Ipregistry', ipreg.security.is_vpn);
    }
  }

  const abuse = abuseRes?.ok ? abuseRes.data?.data : null;
  if (abuse) recordVote('tor', 'AbuseIPDB', abuse.isTor);

  const priorityOrder = ['ipreg', 'ipdata', 'ip2loc', 'ipinfo', 'ipapi', 'ipwho'] as const;
  let bestAsn: string | null = null;
  let bestOrg: string | null = null;
  let bestCoords: { lat: number; lon: number } | null = null;
  let bestTimezone: string | null = null;
  let bestRegion: string | null = null;
  let bestCity: string | null = null;
  for (const key of priorityOrder) {
    const c = candidates[key];
    if (!c) continue;
    if (c.asn) bestAsn ??= c.asn;
    if (c.org) bestOrg ??= c.org;
    if (c.coords) bestCoords ??= c.coords;
    if (c.timezone) bestTimezone ??= c.timezone;
    if (c.region) bestRegion ??= c.region;
    if (c.city) bestCity ??= c.city;
  }

  const riskFlags: RiskFlags = {
    proxy: null,
    vpn: null,
    tor: null,
    datacenter: null,
    relay: null,
    crawler: null,
    abuser: null,
    bogon: null,
  };
  const riskFlagEvidence: RiskFlagEvidence = {};
  for (const key of ALL_FLAG_KEYS) {
    const entries = votes[key];
    if (entries.length === 0) continue;
    const positive = entries.filter((e) => e.value).map((e) => e.source);
    const total = entries.length;
    riskFlagEvidence[key] = { positive, total };
    riskFlags[key] = DETERMINISTIC_FLAGS.has(key)
      ? positive.length >= 1
      : total >= 3
        ? positive.length >= 2
        : positive.length >= 1;
  }

  const ipinfoHasType = Boolean(ipinfo?.asn?.type || ipinfo?.company?.type || ipinfo?.privacy?.hosting);
  const ip2locHasType = Boolean(ip2loc?.usage_type);

  const ispMatrix: IspSourceRow[] = [
    {
      source: 'AbuseIPDB',
      usageType: abuse ? classifyIspCategory(abuse.usageType) : 'unknown',
      companyType: 'unknown',
      rawUsage: abuse?.usageType ?? null,
      rawCompany: null,
      status: !env.ABUSEIPDB_API_KEY ? 'no_key' : abuse ? 'ok' : 'error',
    },
    {
      source: 'IP2Location',
      usageType: ip2loc ? classifyIspCategory(ip2loc.usage_type) : 'unknown',
      companyType: 'unknown',
      rawUsage: ip2loc?.usage_type ?? null,
      rawCompany: null,
      status: !env.IP2LOCATION_API_KEY ? 'no_key' : ip2loc ? (ip2locHasType ? 'ok' : 'skipped') : 'error',
    },
    {
      source: 'ipapi',
      usageType: ipapi
        ? classifyIspCategory(ipapi.asn?.type ?? (ipapi.is_datacenter ? 'hosting' : null))
        : 'unknown',
      companyType: ipapi ? classifyIspCategory(ipapi.company?.type) : 'unknown',
      rawUsage: ipapi?.asn?.type ?? null,
      rawCompany: ipapi?.company?.type ?? null,
      status: ipapi ? 'ok' : 'error',
    },
    {
      source: 'ipdata',
      usageType: ipdata
        ? classifyIspCategory(ipdata.asn?.type ?? (ipdata.threat?.is_datacenter ? 'hosting' : null))
        : 'unknown',
      companyType: 'unknown',
      rawUsage: ipdata?.asn?.type ?? null,
      rawCompany: null,
      status: !env.IPDATA_API_KEY ? 'no_key' : ipdata ? 'ok' : 'error',
    },
    {
      source: 'IPinfo',
      usageType: ipinfo
        ? classifyIspCategory(ipinfo.asn?.type ?? (ipinfo.privacy?.hosting ? 'hosting' : null))
        : 'unknown',
      companyType: ipinfo ? classifyIspCategory(ipinfo.company?.type) : 'unknown',
      rawUsage: ipinfo?.asn?.type ?? null,
      rawCompany: ipinfo?.company?.type ?? null,
      status: ipinfo ? (ipinfoHasType ? 'ok' : 'skipped') : 'error',
    },
    {
      source: 'Ipregistry',
      usageType: ipreg
        ? classifyIspCategory(ipreg.connection?.type ?? (ipreg.security?.is_cloud_provider ? 'hosting' : null))
        : 'unknown',
      companyType: ipreg ? classifyIspCategory(ipreg.company?.type) : 'unknown',
      rawUsage: ipreg?.connection?.type ?? null,
      rawCompany: ipreg?.company?.type ?? null,
      status: !env.IPREGISTRY_API_KEY ? 'no_key' : ipreg ? 'ok' : 'error',
    },
  ];

  const ipapiScore = parseAbuserRatio(ipapi?.asn?.abuser_score ?? ipapi?.company?.abuser_score);
  const dbipThreat = dbip?.threatLevel?.toLowerCase();
  const dbipScore =
    dbipThreat === 'low' ? 10 : dbipThreat === 'medium' ? 50 : dbipThreat === 'high' ? 85 : null;
  const scamScoreRaw =
    scamRes?.ok && scamRes.data?.score !== undefined
      ? Number(scamRes.data.score)
      : scamRes?.ok && scamRes.data?.scamalytics?.scamalytics_score !== undefined
        ? Number(scamRes.data.scamalytics.scamalytics_score)
        : null;
  const scamScore = scamScoreRaw !== null && Number.isFinite(scamScoreRaw) ? scamScoreRaw : null;

  let ipdataScore: number | null = null;
  if (ipdata?.threat) {
    const sc = ipdata.threat.scores;
    if (sc && typeof sc.trust_score === 'number') {
      const invertedTrust = Math.max(0, Math.min(100, 100 - sc.trust_score));
      ipdataScore =
        typeof sc.threat_score === 'number'
          ? Math.round((invertedTrust + sc.threat_score) / 2)
          : invertedTrust;
    } else if (sc && typeof sc.threat_score === 'number') {
      ipdataScore = Math.max(0, Math.min(100, Math.round(sc.threat_score)));
    } else {
      let heuristic = 0;
      if (ipdata.threat.is_tor) heuristic += 70;
      if (ipdata.threat.is_vpn) heuristic += 55;
      if (ipdata.threat.is_proxy) heuristic += 55;
      if (ipdata.threat.is_known_abuser || ipdata.threat.is_known_attacker) heuristic += 60;
      if (ipdata.threat.is_datacenter) heuristic += 25;
      if ((ipdata.threat.blocklists?.length ?? 0) > 0) {
        heuristic += Math.min(50, (ipdata.threat.blocklists?.length ?? 0) * 20);
      }
      ipdataScore = Math.min(100, heuristic);
    }
  }

  const riskScores: RiskSourceRow[] = [
    {
      source: 'AbuseIPDB',
      score: abuse?.abuseConfidenceScore ?? null,
      displayValue:
        abuse?.abuseConfidenceScore !== undefined ? String(abuse.abuseConfidenceScore) : '-',
      level: scoreToRiskLevel(abuse?.abuseConfidenceScore),
      status: !env.ABUSEIPDB_API_KEY ? 'no_key' : abuse ? 'ok' : 'error',
    },
    ...(env.IPDATA_API_KEY
      ? [
          {
            source: 'ipdata',
            score: ipdataScore,
            displayValue: ipdataScore !== null ? String(ipdataScore) : '-',
            level: scoreToRiskLevel(ipdataScore),
            status: ipdata ? ('ok' as const) : ('error' as const),
          },
        ]
      : []),
    {
      source: 'DB-IP',
      score: dbipScore,
      displayValue: dbipThreat ?? '-',
      level:
        dbipThreat === 'low'
          ? 'low'
          : dbipThreat === 'medium'
            ? 'medium'
            : dbipThreat === 'high'
              ? 'high'
              : 'unknown',
      status: !env.DBIP_API_KEY ? 'no_key' : dbip ? (dbipThreat ? 'ok' : 'skipped') : 'error',
    },
    {
      source: 'IP2Location',
      score: ip2loc?.fraud_score ?? null,
      displayValue: ip2loc?.fraud_score !== undefined ? String(ip2loc.fraud_score) : '-',
      level: scoreToRiskLevel(ip2loc?.fraud_score),
      status: !env.IP2LOCATION_API_KEY
        ? 'no_key'
        : ip2loc
          ? ip2loc.fraud_score !== undefined
            ? 'ok'
            : 'skipped'
          : 'error',
    },
    {
      source: 'ipapi',
      score: ipapiScore,
      displayValue: ipapiScore !== null ? String(ipapiScore) : '-',
      level: scoreToRiskLevel(ipapiScore),
      status: ipapi ? (ipapiScore !== null ? 'ok' : 'skipped') : 'error',
    },
    {
      source: 'Scamalytics',
      score: scamScore,
      displayValue: scamScore !== null ? String(scamScore) : '-',
      level: scoreToRiskLevel(scamScore),
      status: !(env.SCAMALYTICS_API_KEY && env.SCAMALYTICS_USER)
        ? 'no_key'
        : scamScore !== null
          ? 'ok'
          : 'error',
    },
  ];

  return {
    geoItems,
    ispMatrix,
    riskScores,
    riskFlags,
    riskFlagEvidence,
    bestAsn,
    bestOrg,
    bestCoords,
    bestTimezone,
    bestRegion,
    bestCity,
  };
}

function majorityVote(values: Array<string | null | undefined>): string | null {
  const counts = new Map<string, number>();
  for (const v of values) {
    if (!v) continue;
    const upper = v.toUpperCase().trim();
    if (!upper) continue;
    counts.set(upper, (counts.get(upper) ?? 0) + 1);
  }
  let best: string | null = null;
  let max = 0;
  for (const [k, c] of counts) {
    if (c > max) {
      max = c;
      best = k;
    }
  }
  return best;
}

async function cachedLayer<T>(
  cacheKey: string,
  ttlSec: number,
  forceRefresh: boolean,
  ctx: WorkerExecutionContext,
  factory: () => Promise<T>
): Promise<{ value: T; hit: boolean }> {
  const cache = (caches as unknown as { default?: Cache }).default;
  const req = new Request(`https://ip-lens.cache.internal/${cacheKey}`);
  if (cache && !forceRefresh) {
    const matched = await cache.match(req);
    if (matched) {
      try {
        return { value: (await matched.json()) as T, hit: true };
      } catch {
        // fallback to fresh fetch
      }
    }
  }
  const value = await factory();
  if (cache && ttlSec > 0) {
    const res = new Response(JSON.stringify(value), {
      headers: {
        'Content-Type': 'application/json',
        'Cache-Control': `public, max-age=${ttlSec}`,
      },
    });
    ctx.waitUntil(cache.put(req, res));
  }
  return { value, hit: false };
}

export async function runWorkerIpProbe(
  ip: string,
  env: WorkerEnv,
  ctx: WorkerExecutionContext,
  options: {
    sourceMode: 'web' | 'search' | 'agent';
    forceRefresh?: boolean;
    requestMeta?: RequestMeta;
    unlocks?: ServiceUnlockItem[];
    onStage?: (stage: string, payload: unknown) => void;
  }
): Promise<ProbeReport> {
  const startedAt = Date.now();
  const version = getIpVersion(ip) === 6 ? 6 : 4;
  const force = Boolean(options.forceRefresh);
  const geoTtl = Number.parseInt(env.CACHE_TTL_GEO_SEC ?? '86400', 10) || 86400;
  const riskTtl = Number.parseInt(env.CACHE_TTL_RISK_SEC ?? '21600', 10) || 21600;
  const dnsblTtl = Number.parseInt(env.CACHE_TTL_DNSBL_SEC ?? '1800', 10) || 1800;

  const rdapPromise = cachedLayer(`rdap/v1/${encodeURIComponent(ip)}`, geoTtl, force, ctx, () =>
    probeRdap(ip)
  ).then((r) => {
    options.onStage?.('rdap', r.value);
    return r;
  });

  const rdnsPromise = cachedLayer(`rdns/v1/${encodeURIComponent(ip)}`, geoTtl, force, ctx, async () => ({
    ptr: await probeRdnsDoh(ip),
  }));

  const dnsblPromise = cachedLayer(`dnsbl/v1/${encodeURIComponent(ip)}`, dnsblTtl, force, ctx, () =>
    probeDnsblDoh(ip)
  ).then((r) => {
    options.onStage?.('dnsbl', r.value);
    return r;
  });

  const providersPromise = cachedLayer(
    `providers/v1/${encodeURIComponent(ip)}`,
    riskTtl,
    force,
    ctx,
    () => probeAllProviders(ip, env)
  ).then((r) => {
    options.onStage?.('providers', r.value);
    return r;
  });

  const [rdapRes, rdnsRes, dnsblRes, providersRes] = await Promise.all([
    rdapPromise,
    rdnsPromise,
    dnsblPromise,
    providersPromise,
  ]);

  const rdap = rdapRes.value;
  const rdns = rdnsRes.value.ptr;
  const dnsbl: DnsblSummary = dnsblRes.value;
  const providers = providersRes.value;
  const allCached = rdapRes.hit && dnsblRes.hit && providersRes.hit;

  const geoCompare = [...providers.geoItems];
  const usageCountryCode = majorityVote(providers.geoItems.map((g) => g.countryCode));
  const registrationCountryCode = rdap.countryCode;

  let isNative: boolean | null = null;
  let nativeLabel: 'native' | 'broadcast' | 'unknown' = 'unknown';
  if (registrationCountryCode && usageCountryCode) {
    isNative = registrationCountryCode === usageCountryCode;
    nativeLabel = isNative ? 'native' : 'broadcast';
  }

  const basic: BasicInfo = {
    ip,
    version,
    asn: providers.bestAsn,
    asOrg: providers.bestOrg ?? rdap.name,
    registrationCountryCode,
    registrationCountry: countryNameZh(registrationCountryCode),
    usageCountryCode,
    usageCountry: countryNameZh(usageCountryCode),
    region: providers.bestRegion,
    city: providers.bestCity,
    latitude: providers.bestCoords?.lat ?? null,
    longitude: providers.bestCoords?.lon ?? null,
    timezone: providers.bestTimezone,
    isNative,
    nativeLabel,
    cidr: rdap.cidr,
    rir: rdap.rir,
    rdns,
  };

  const purity = computePuritySummary({
    riskScores: providers.riskScores,
    dnsbl,
    ispMatrix: providers.ispMatrix,
    riskFlags: providers.riskFlags,
    riskFlagEvidence: providers.riskFlagEvidence,
    isNative,
  });

  const verdict = buildDeveloperVerdict({
    basic,
    geoCompare,
    ispMatrix: providers.ispMatrix,
    riskScores: providers.riskScores,
    riskFlags: providers.riskFlags,
    riskFlagEvidence: providers.riskFlagEvidence,
    dnsbl,
  });

  const aiStability = evaluateAiStability({
    basic,
    geoCompare,
    riskScores: providers.riskScores,
    riskFlags: providers.riskFlags,
    riskFlagEvidence: providers.riskFlagEvidence,
    dnsbl,
    ipKind: verdict.ipKind,
    unlocks: options.unlocks,
  });

  return {
    createdAt: new Date().toISOString(),
    sourceMode: options.sourceMode,
    cached: allCached,
    durationMs: Date.now() - startedAt,
    basic,
    geoCompare,
    ispMatrix: providers.ispMatrix,
    riskScores: providers.riskScores,
    riskFlags: providers.riskFlags,
    riskFlagEvidence: providers.riskFlagEvidence,
    dnsbl,
    purity,
    verdict,
    aiStability,
    unlocks: options.unlocks ?? [],
    requestMeta: options.requestMeta,
  };
}
