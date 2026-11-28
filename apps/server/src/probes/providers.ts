import {
  classifyIspCategory,
  countryNameZh,
  scoreToRiskLevel,
  type GeoCompareItem,
  type IspSourceRow,
  type RiskFlagEvidence,
  type RiskFlags,
  type RiskSourceRow,
} from '@ip-lens/shared';
import { config } from '../config.ts';
import { fetchJson } from '../utils/http.ts';

export interface ProviderBundle {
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

interface IpApiIsResp {
  error?: string;
  is_bogon?: boolean;
  is_crawler?: boolean;
  is_datacenter?: boolean;
  is_tor?: boolean;
  is_proxy?: boolean;
  is_vpn?: boolean;
  is_abuser?: boolean;
  company?: { name?: string; abuser_score?: string; type?: string };
  asn?: { asn?: number; org?: string; descr?: string; type?: string; abuser_score?: string };
  location?: {
    country?: string;
    country_code?: string;
    state?: string;
    city?: string;
    latitude?: number;
    longitude?: number;
    timezone?: string;
  };
}

interface IpInfoResp {
  ip?: string;
  city?: string;
  region?: string;
  country?: string;
  loc?: string;
  org?: string;
  timezone?: string;
  asn?: { asn?: string; name?: string; type?: string };
  company?: { name?: string; type?: string };
  privacy?: { vpn?: boolean; proxy?: boolean; tor?: boolean; relay?: boolean; hosting?: boolean };
}

interface IpWhoIsResp {
  success?: boolean;
  country?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  connection?: { asn?: number; org?: string; isp?: string };
  timezone?: { id?: string };
}

interface AbuseIpDbResp {
  data?: {
    abuseConfidenceScore?: number;
    countryCode?: string;
    usageType?: string;
    isp?: string;
    isTor?: boolean;
  };
}

interface Ip2LocationResp {
  country_code?: string;
  country_name?: string;
  region_name?: string;
  city_name?: string;
  latitude?: number;
  longitude?: number;
  time_zone?: string;
  asn?: string;
  as?: string;
  is_proxy?: boolean;
  fraud_score?: number;
  usage_type?: string;
  proxy?: {
    proxy_type?: string;
    is_vpn?: boolean;
    is_tor?: boolean;
    is_data_center?: boolean;
    is_public_proxy?: boolean;
    is_web_crawler?: boolean;
  };
}

interface IpDataResp {
  country_name?: string;
  country_code?: string;
  region?: string;
  city?: string;
  latitude?: number;
  longitude?: number;
  asn?: { asn?: string; name?: string; type?: string };
  time_zone?: { name?: string };
  threat?: {
    is_tor?: boolean;
    is_vpn?: boolean;
    is_icloud_relay?: boolean;
    is_proxy?: boolean;
    is_datacenter?: boolean;
    is_anonymous?: boolean;
    is_known_attacker?: boolean;
    is_known_abuser?: boolean;
    is_threat?: boolean;
    is_bogon?: boolean;
    blocklists?: Array<{ name?: string; site?: string; type?: string }>;
    scores?: {
      vpn_score?: number;
      proxy_score?: number;
      threat_score?: number;
      trust_score?: number;
    };
  };
}

interface IpRegistryResp {
  location?: {
    country?: { code?: string; name?: string };
    region?: { name?: string };
    city?: string;
    latitude?: number;
    longitude?: number;
  };
  company?: { name?: string; type?: string };
  connection?: { asn?: number; organization?: string; type?: string };
  time_zone?: { id?: string };
  security?: {
    is_abuser?: boolean;
    is_bogon?: boolean;
    is_cloud_provider?: boolean;
    is_proxy?: boolean;
    is_relay?: boolean;
    is_tor?: boolean;
    is_vpn?: boolean;
  };
}

interface DbIpResp {
  countryCode?: string;
  countryName?: string;
  stateProv?: string;
  city?: string;
  threatLevel?: string;
}

interface ScamalyticsResp {
  status?: string;
  score?: number | string;
  risk?: string;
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
const ALL_FLAG_KEYS: FlagKey[] = [
  'proxy',
  'vpn',
  'tor',
  'datacenter',
  'relay',
  'crawler',
  'abuser',
  'bogon',
];

// Deterministic lists (Tor exits, RFC bogons) remain confirmed on any single hit.
const DETERMINISTIC_FLAGS = new Set<FlagKey>(['tor', 'bogon']);

export function resolveRiskFlagsWithConsensus(
  votes: Record<FlagKey, Array<{ source: string; value: boolean }>>
): { riskFlags: RiskFlags; riskFlagEvidence: RiskFlagEvidence } {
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
    if (entries.length === 0) {
      riskFlags[key] = null;
      continue;
    }
    const positive = entries.filter((e) => e.value).map((e) => e.source);
    const total = entries.length;
    riskFlagEvidence[key] = { positive, total };

    if (DETERMINISTIC_FLAGS.has(key)) {
      riskFlags[key] = positive.length >= 1;
    } else if (total >= 3) {
      // With 3+ active providers evaluating the flag, require >= 2 consensus to avoid single-source false positives.
      // Single-source hits remain recorded in riskFlagEvidence and surface as 'caution' in buildDeveloperVerdict.
      riskFlags[key] = positive.length >= 2;
    } else {
      riskFlags[key] = positive.length >= 1;
    }
  }

  return { riskFlags, riskFlagEvidence };
}

function parseAbuserRatio(raw?: string): number | null {
  if (!raw) return null;
  const match = raw.match(/([\d.]+)/);
  if (!match) return null;
  const val = Number.parseFloat(match[1] ?? '');
  if (!Number.isFinite(val)) return null;
  // ipapi.is abuser_score is a 0..1 float like "0.0002 (Very Low)"
  if (val <= 1) return Math.round(val * 100);
  return Math.min(100, Math.round(val));
}

export async function probeAllProviders(ip: string): Promise<ProviderBundle> {
  const ipEncoded = encodeURIComponent(ip);

  const UPSTREAM_TIMEOUT_MS = 6500;

  const [
    ipapiRes,
    ipinfoRes,
    ipwhoRes,
    abuseRes,
    ip2locRes,
    ipdataRes,
    ipregRes,
    dbipRes,
    scamRes,
  ] = await Promise.all([
    // 1. ipapi.is (free tier works without key, optional key increases quota)
    fetchJson<IpApiIsResp>(
      config.keys.ipapiIs
        ? `https://api.ipapi.is/?q=${ipEncoded}&key=${encodeURIComponent(config.keys.ipapiIs)}`
        : `https://api.ipapi.is/?q=${ipEncoded}`,
      { timeoutMs: UPSTREAM_TIMEOUT_MS }
    ),
    // 2. IPinfo (free without token, richer/higher quota with token)
    fetchJson<IpInfoResp>(
      config.keys.ipinfo
        ? `https://ipinfo.io/${ipEncoded}/json?token=${encodeURIComponent(config.keys.ipinfo)}`
        : `https://ipinfo.io/${ipEncoded}/json`,
      { timeoutMs: UPSTREAM_TIMEOUT_MS }
    ),
    // 3. ipwho.is (zero-key GeoIP fallback)
    fetchJson<IpWhoIsResp>(`https://ipwho.is/${ipEncoded}`, { timeoutMs: UPSTREAM_TIMEOUT_MS }),
    // 4. AbuseIPDB (requires key)
    config.keys.abuseipdb
      ? fetchJson<AbuseIpDbResp>(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${ipEncoded}&maxAgeInDays=90`,
          {
            timeoutMs: UPSTREAM_TIMEOUT_MS,
            headers: { Key: config.keys.abuseipdb },
          }
        )
      : Promise.resolve(null),
    // 5. IP2Location.io (requires key)
    config.keys.ip2location
      ? fetchJson<Ip2LocationResp>(
          `https://api.ip2location.io/?key=${encodeURIComponent(config.keys.ip2location)}&ip=${ipEncoded}`,
          { timeoutMs: UPSTREAM_TIMEOUT_MS }
        )
      : Promise.resolve(null),
    // 6. ipdata (requires key)
    config.keys.ipdata
      ? fetchJson<IpDataResp>(
          `https://api.ipdata.co/${ipEncoded}?api-key=${encodeURIComponent(config.keys.ipdata)}`,
          { timeoutMs: UPSTREAM_TIMEOUT_MS }
        )
      : Promise.resolve(null),
    // 7. Ipregistry (requires key)
    config.keys.ipregistry
      ? fetchJson<IpRegistryResp>(
          `https://api.ipregistry.co/${ipEncoded}?key=${encodeURIComponent(config.keys.ipregistry)}`,
          { timeoutMs: UPSTREAM_TIMEOUT_MS }
        )
      : Promise.resolve(null),
    // 8. DB-IP (free endpoint for basic geo; paid key adds threatLevel)
    fetchJson<DbIpResp>(
      config.keys.dbip
        ? `https://api.db-ip.com/v2/${encodeURIComponent(config.keys.dbip)}/${ipEncoded}`
        : `https://api.db-ip.com/v2/free/${ipEncoded}`,
      { timeoutMs: UPSTREAM_TIMEOUT_MS }
    ),
    // 9. Scamalytics (requires user + key)
    config.keys.scamalyticsKey && config.keys.scamalyticsUser
      ? fetchJson<ScamalyticsResp>(
          `https://api11.scamalytics.com/${encodeURIComponent(config.keys.scamalyticsUser)}/?key=${encodeURIComponent(config.keys.scamalyticsKey)}&ip=${ipEncoded}`,
          { timeoutMs: UPSTREAM_TIMEOUT_MS }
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

  // --- Process ipapi.is ---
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

  // --- Process IPinfo ---
  const ipinfo = ipinfoRes.ok ? ipinfoRes.data : null;
  if (ipinfo && ipinfo.country) {
    const cc = ipinfo.country.toUpperCase();
    let asnStr = ipinfo.asn?.asn ?? null;
    let orgStr = ipinfo.asn?.name ?? ipinfo.company?.name ?? null;
    if (!asnStr && ipinfo.org) {
      const m = ipinfo.org.match(/^(AS\d+)\s*(.*)$/i);
      if (m) {
        asnStr = m[1]?.toUpperCase() ?? null;
        orgStr = orgStr ?? (m[2]?.trim() || null);
      } else {
        orgStr = orgStr ?? ipinfo.org;
      }
    }
    let coords: { lat: number; lon: number } | null = null;
    if (ipinfo.loc) {
      const [latS, lonS] = ipinfo.loc.split(',');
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

  // --- Process ipwho.is ---
  const ipwho = ipwhoRes.ok && ipwhoRes.data?.success !== false ? ipwhoRes.data : null;
  if (ipwho && ipwho.country_code) {
    const cc = ipwho.country_code.toUpperCase();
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

  // --- Process DB-IP ---
  const dbip = dbipRes.ok ? dbipRes.data : null;
  if (dbip && dbip.countryCode) {
    const cc = dbip.countryCode.toUpperCase();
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

  // --- Process IP2Location ---
  const ip2loc = ip2locRes?.ok ? ip2locRes.data : null;
  if (ip2loc && ip2loc.country_code) {
    const cc = ip2loc.country_code.toUpperCase();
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
      timezone: null, // IP2Location returns UTC offset ("+08:00"), not IANA timezone name
      region: ip2loc.region_name ?? null,
      city: ip2loc.city_name ?? null,
    };
    recordVote('proxy', 'IP2Location', ip2loc.is_proxy ?? ip2loc.proxy?.is_public_proxy);
    recordVote('vpn', 'IP2Location', ip2loc.proxy?.is_vpn);
    recordVote('tor', 'IP2Location', ip2loc.proxy?.is_tor);
    recordVote('datacenter', 'IP2Location', ip2loc.proxy?.is_data_center);
    recordVote('crawler', 'IP2Location', ip2loc.proxy?.is_web_crawler);
  }

  // --- Process ipdata ---
  const ipdata = ipdataRes?.ok ? ipdataRes.data : null;
  if (ipdata) {
    if (ipdata.country_code) {
      const cc = ipdata.country_code.toUpperCase();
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
      const hasAbuserField =
        ipdata.threat.is_known_abuser !== undefined ||
        ipdata.threat.is_known_attacker !== undefined ||
        ipdata.threat.is_threat !== undefined;
      if (hasAbuserField) {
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

  // --- Process Ipregistry ---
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

  // --- Process AbuseIPDB ---
  const abuse = abuseRes?.ok ? abuseRes.data?.data : null;
  if (abuse) {
    recordVote('tor', 'AbuseIPDB', abuse.isTor);
  }

  // --- Resolve best Geo / ASN fields by explicit provider reliability priority ---
  // Commercial / registered providers take precedence over anonymous free fallbacks.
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

  const { riskFlags, riskFlagEvidence } = resolveRiskFlagsWithConsensus(votes);

  // --- Build 6-source ISP Type Matrix ---
  const ipinfoHasType = Boolean(
    ipinfo?.asn?.type || ipinfo?.company?.type || ipinfo?.privacy?.hosting
  );
  const ip2locHasType = Boolean(ip2loc?.usage_type);

  const ispMatrix: IspSourceRow[] = [
    {
      source: 'AbuseIPDB',
      usageType: abuse ? classifyIspCategory(abuse.usageType) : 'unknown',
      companyType: 'unknown',
      rawUsage: abuse?.usageType ?? null,
      rawCompany: null,
      status: !config.keys.abuseipdb ? 'no_key' : abuse ? 'ok' : 'error',
    },
    {
      source: 'IP2Location',
      usageType: ip2loc ? classifyIspCategory(ip2loc.usage_type) : 'unknown',
      companyType: 'unknown',
      rawUsage: ip2loc?.usage_type ?? null,
      rawCompany: null,
      status: !config.keys.ip2location
        ? 'no_key'
        : ip2loc
          ? ip2locHasType
            ? 'ok'
            : 'skipped'
          : 'error',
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
      status: !config.keys.ipdata ? 'no_key' : ipdata ? 'ok' : 'error',
    },
    {
      source: 'IPinfo',
      usageType: ipinfo
        ? classifyIspCategory(
            ipinfo.asn?.type ?? (ipinfo.privacy?.hosting ? 'hosting' : null)
          )
        : 'unknown',
      companyType: ipinfo ? classifyIspCategory(ipinfo.company?.type) : 'unknown',
      rawUsage: ipinfo?.asn?.type ?? null,
      rawCompany: ipinfo?.company?.type ?? null,
      status: ipinfo ? (ipinfoHasType ? 'ok' : 'skipped') : 'error',
    },
    {
      source: 'Ipregistry',
      usageType: ipreg
        ? classifyIspCategory(
            ipreg.connection?.type ?? (ipreg.security?.is_cloud_provider ? 'hosting' : null)
          )
        : 'unknown',
      companyType: ipreg ? classifyIspCategory(ipreg.company?.type) : 'unknown',
      rawUsage: ipreg?.connection?.type ?? null,
      rawCompany: ipreg?.company?.type ?? null,
      status: !config.keys.ipregistry ? 'no_key' : ipreg ? 'ok' : 'error',
    },
  ];

  // --- Build Risk Scores ---
  const ipapiScore = parseAbuserRatio(ipapi?.asn?.abuser_score ?? ipapi?.company?.abuser_score);
  const dbipThreat = dbip?.threatLevel?.toLowerCase();
  const dbipScore =
    dbipThreat === 'low' ? 10 : dbipThreat === 'medium' ? 50 : dbipThreat === 'high' ? 85 : null;
  const scamScoreRaw =
    scamRes?.ok && scamRes.data?.score !== undefined ? Number(scamRes.data.score) : null;
  const scamScore =
    scamScoreRaw !== null && Number.isFinite(scamScoreRaw) ? scamScoreRaw : null;

  // Derive ipdata risk score from official threat.scores (trust_score / threat_score) or threat flags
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
      status: !config.keys.abuseipdb ? 'no_key' : abuse ? 'ok' : 'error',
    },
    ...(config.keys.ipdata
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
      status: !config.keys.dbip
        ? 'no_key'
        : dbip
          ? dbipThreat
            ? 'ok'
            : 'skipped'
          : 'error',
    },
    {
      source: 'IP2Location',
      score: ip2loc?.fraud_score ?? null,
      displayValue: ip2loc?.fraud_score !== undefined ? String(ip2loc.fraud_score) : '-',
      level: scoreToRiskLevel(ip2loc?.fraud_score),
      status: !config.keys.ip2location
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
      status: !(config.keys.scamalyticsKey && config.keys.scamalyticsUser)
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
