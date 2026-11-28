import {
  classifyIspCategory,
  countryNameZh,
  scoreToRiskLevel,
  type GeoCompareItem,
  type IspSourceRow,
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
  bestAsn: string | null;
  bestOrg: string | null;
  bestCoords: { lat: number; lon: number } | null;
  bestTimezone: string | null;
  bestRegion: string | null;
  bestCity: string | null;
}

interface IpApiIsResp {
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
    is_icloud_relay?: boolean;
    is_proxy?: boolean;
    is_datacenter?: boolean;
    is_anonymous?: boolean;
    is_known_attacker?: boolean;
    is_known_abuser?: boolean;
    is_bogon?: boolean;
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

function mergeFlag(prev: boolean | null, next: boolean | undefined): boolean | null {
  if (next === undefined) return prev;
  if (prev === true || next === true) return true;
  return false;
}

export async function probeAllProviders(ip: string): Promise<ProviderBundle> {
  const ipEncoded = encodeURIComponent(ip);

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
      { timeoutMs: 3500 }
    ),
    // 2. IPinfo (free without token, richer with token)
    fetchJson<IpInfoResp>(
      config.keys.ipinfo
        ? `https://ipinfo.io/${ipEncoded}/json?token=${encodeURIComponent(config.keys.ipinfo)}`
        : `https://ipinfo.io/${ipEncoded}/json`,
      { timeoutMs: 3500 }
    ),
    // 3. ipwho.is (zero-key GeoIP fallback)
    fetchJson<IpWhoIsResp>(`https://ipwho.is/${ipEncoded}`, { timeoutMs: 3500 }),
    // 4. AbuseIPDB (requires key)
    config.keys.abuseipdb
      ? fetchJson<AbuseIpDbResp>(
          `https://api.abuseipdb.com/api/v2/check?ipAddress=${ipEncoded}&maxAgeInDays=90`,
          {
            timeoutMs: 3500,
            headers: { Key: config.keys.abuseipdb },
          }
        )
      : Promise.resolve(null),
    // 5. IP2Location.io (requires key for usage_type/fraud)
    config.keys.ip2location
      ? fetchJson<Ip2LocationResp>(
          `https://api.ip2location.io/?key=${encodeURIComponent(config.keys.ip2location)}&ip=${ipEncoded}`,
          { timeoutMs: 3500 }
        )
      : Promise.resolve(null),
    // 6. ipdata (requires key)
    config.keys.ipdata
      ? fetchJson<IpDataResp>(
          `https://api.ipdata.co/${ipEncoded}?api-key=${encodeURIComponent(config.keys.ipdata)}`,
          { timeoutMs: 3500 }
        )
      : Promise.resolve(null),
    // 7. Ipregistry (requires key)
    config.keys.ipregistry
      ? fetchJson<IpRegistryResp>(
          `https://api.ipregistry.co/${ipEncoded}?key=${encodeURIComponent(config.keys.ipregistry)}`,
          { timeoutMs: 3500 }
        )
      : Promise.resolve(null),
    // 8. DB-IP (free endpoint for basic geo; paid key adds threatLevel)
    fetchJson<DbIpResp>(
      config.keys.dbip
        ? `https://api.db-ip.com/v2/${encodeURIComponent(config.keys.dbip)}/${ipEncoded}`
        : `https://api.db-ip.com/v2/free/${ipEncoded}`,
      { timeoutMs: 3500 }
    ),
    // 9. Scamalytics (requires user + key)
    config.keys.scamalyticsKey && config.keys.scamalyticsUser
      ? fetchJson<ScamalyticsResp>(
          `https://api11.scamalytics.com/${encodeURIComponent(config.keys.scamalyticsUser)}/?key=${encodeURIComponent(config.keys.scamalyticsKey)}&ip=${ipEncoded}`,
          { timeoutMs: 3500 }
        )
      : Promise.resolve(null),
  ]);

  const geoItems: GeoCompareItem[] = [];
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

  let bestAsn: string | null = null;
  let bestOrg: string | null = null;
  let bestCoords: { lat: number; lon: number } | null = null;
  let bestTimezone: string | null = null;
  let bestRegion: string | null = null;
  let bestCity: string | null = null;

  // --- Process ipapi.is ---
  const ipapi = ipapiRes.ok ? ipapiRes.data : null;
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
    if (asnStr) bestAsn ??= asnStr;
    if (orgStr) bestOrg ??= orgStr;
    if (ipapi.location?.latitude !== undefined && ipapi.location?.longitude !== undefined) {
      bestCoords ??= { lat: ipapi.location.latitude, lon: ipapi.location.longitude };
    }
    if (ipapi.location?.timezone) bestTimezone ??= ipapi.location.timezone;
    if (ipapi.location?.state) bestRegion ??= ipapi.location.state;
    if (ipapi.location?.city) bestCity ??= ipapi.location.city;

    riskFlags.proxy = mergeFlag(riskFlags.proxy, ipapi.is_proxy);
    riskFlags.vpn = mergeFlag(riskFlags.vpn, ipapi.is_vpn);
    riskFlags.tor = mergeFlag(riskFlags.tor, ipapi.is_tor);
    riskFlags.datacenter = mergeFlag(riskFlags.datacenter, ipapi.is_datacenter);
    riskFlags.crawler = mergeFlag(riskFlags.crawler, ipapi.is_crawler);
    riskFlags.abuser = mergeFlag(riskFlags.abuser, ipapi.is_abuser);
    riskFlags.bogon = mergeFlag(riskFlags.bogon, ipapi.is_bogon);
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
    if (asnStr) bestAsn ??= asnStr;
    if (orgStr) bestOrg ??= orgStr;
    if (ipinfo.loc) {
      const [latS, lonS] = ipinfo.loc.split(',');
      const lat = Number(latS);
      const lon = Number(lonS);
      if (Number.isFinite(lat) && Number.isFinite(lon)) bestCoords ??= { lat, lon };
    }
    if (ipinfo.timezone) bestTimezone ??= ipinfo.timezone;
    if (ipinfo.region) bestRegion ??= ipinfo.region;
    if (ipinfo.city) bestCity ??= ipinfo.city;

    if (ipinfo.privacy) {
      riskFlags.vpn = mergeFlag(riskFlags.vpn, ipinfo.privacy.vpn);
      riskFlags.proxy = mergeFlag(riskFlags.proxy, ipinfo.privacy.proxy);
      riskFlags.tor = mergeFlag(riskFlags.tor, ipinfo.privacy.tor);
      riskFlags.relay = mergeFlag(riskFlags.relay, ipinfo.privacy.relay);
      riskFlags.datacenter = mergeFlag(riskFlags.datacenter, ipinfo.privacy.hosting);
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
    if (asnStr) bestAsn ??= asnStr;
    if (orgStr) bestOrg ??= orgStr;
    if (ipwho.latitude !== undefined && ipwho.longitude !== undefined) {
      bestCoords ??= { lat: ipwho.latitude, lon: ipwho.longitude };
    }
    if (ipwho.timezone?.id) bestTimezone ??= ipwho.timezone.id;
    if (ipwho.region) bestRegion ??= ipwho.region;
    if (ipwho.city) bestCity ??= ipwho.city;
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
    geoItems.push({
      source: 'IP2Location',
      countryCode: cc,
      country: countryNameZh(cc, ip2loc.country_name ?? '-'),
      region: ip2loc.region_name ?? null,
      city: ip2loc.city_name ?? null,
      asn: ip2loc.asn ? `AS${ip2loc.asn}` : null,
      org: ip2loc.as ?? null,
      latencyMs: ip2locRes?.latencyMs ?? null,
      status: 'ok',
    });
    riskFlags.proxy = mergeFlag(riskFlags.proxy, ip2loc.is_proxy ?? ip2loc.proxy?.is_public_proxy);
    riskFlags.vpn = mergeFlag(riskFlags.vpn, ip2loc.proxy?.is_vpn);
    riskFlags.tor = mergeFlag(riskFlags.tor, ip2loc.proxy?.is_tor);
    riskFlags.datacenter = mergeFlag(riskFlags.datacenter, ip2loc.proxy?.is_data_center);
    riskFlags.crawler = mergeFlag(riskFlags.crawler, ip2loc.proxy?.is_web_crawler);
  }

  // --- Process ipdata ---
  const ipdata = ipdataRes?.ok ? ipdataRes.data : null;
  if (ipdata && ipdata.threat) {
    riskFlags.tor = mergeFlag(riskFlags.tor, ipdata.threat.is_tor);
    riskFlags.relay = mergeFlag(riskFlags.relay, ipdata.threat.is_icloud_relay);
    riskFlags.proxy = mergeFlag(riskFlags.proxy, ipdata.threat.is_proxy);
    riskFlags.datacenter = mergeFlag(riskFlags.datacenter, ipdata.threat.is_datacenter);
    riskFlags.abuser = mergeFlag(riskFlags.abuser, ipdata.threat.is_known_abuser || ipdata.threat.is_known_attacker);
    riskFlags.bogon = mergeFlag(riskFlags.bogon, ipdata.threat.is_bogon);
  }

  // --- Process Ipregistry ---
  const ipreg = ipregRes?.ok ? ipregRes.data : null;
  if (ipreg?.security) {
    riskFlags.abuser = mergeFlag(riskFlags.abuser, ipreg.security.is_abuser);
    riskFlags.bogon = mergeFlag(riskFlags.bogon, ipreg.security.is_bogon);
    riskFlags.datacenter = mergeFlag(riskFlags.datacenter, ipreg.security.is_cloud_provider);
    riskFlags.proxy = mergeFlag(riskFlags.proxy, ipreg.security.is_proxy);
    riskFlags.relay = mergeFlag(riskFlags.relay, ipreg.security.is_relay);
    riskFlags.tor = mergeFlag(riskFlags.tor, ipreg.security.is_tor);
    riskFlags.vpn = mergeFlag(riskFlags.vpn, ipreg.security.is_vpn);
  }

  // --- Process AbuseIPDB ---
  const abuse = abuseRes?.ok ? abuseRes.data?.data : null;
  if (abuse) {
    riskFlags.tor = mergeFlag(riskFlags.tor, abuse.isTor);
  }

  // --- Build 6-source ISP Type Matrix (matching screenshot layout) ---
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
      status: !config.keys.ip2location ? 'no_key' : ip2loc ? 'ok' : 'error',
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
      usageType: ipdata ? classifyIspCategory(ipdata.asn?.type) : 'unknown',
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
      status: ipinfo ? 'ok' : 'error',
    },
    {
      source: 'Ipregistry',
      usageType: ipreg ? classifyIspCategory(ipreg.connection?.type) : 'unknown',
      companyType: ipreg ? classifyIspCategory(ipreg.company?.type) : 'unknown',
      rawUsage: ipreg?.connection?.type ?? null,
      rawCompany: ipreg?.company?.type ?? null,
      status: !config.keys.ipregistry ? 'no_key' : ipreg ? 'ok' : 'error',
    },
  ];

  // --- Build 5-source Risk Scores (matching screenshot layout) ---
  const ipapiScore = parseAbuserRatio(ipapi?.asn?.abuser_score ?? ipapi?.company?.abuser_score);
  const dbipThreat = dbip?.threatLevel?.toLowerCase();
  const dbipScore =
    dbipThreat === 'low' ? 10 : dbipThreat === 'medium' ? 50 : dbipThreat === 'high' ? 85 : null;
  const scamScoreRaw = scamRes?.ok && scamRes.data?.score !== undefined
    ? Number(scamRes.data.score)
    : null;
  const scamScore = scamScoreRaw !== null && Number.isFinite(scamScoreRaw) ? scamScoreRaw : null;

  const riskScores: RiskSourceRow[] = [
    {
      source: 'AbuseIPDB',
      score: abuse?.abuseConfidenceScore ?? null,
      displayValue: abuse?.abuseConfidenceScore !== undefined ? String(abuse.abuseConfidenceScore) : '-',
      level: scoreToRiskLevel(abuse?.abuseConfidenceScore),
      status: !config.keys.abuseipdb ? 'no_key' : abuse ? 'ok' : 'error',
    },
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
      status: !config.keys.dbip ? 'no_key' : dbipThreat ? 'ok' : 'error',
    },
    {
      source: 'IP2Location',
      score: ip2loc?.fraud_score ?? null,
      displayValue: ip2loc?.fraud_score !== undefined ? String(ip2loc.fraud_score) : '-',
      level: scoreToRiskLevel(ip2loc?.fraud_score),
      status: !config.keys.ip2location ? 'no_key' : ip2loc?.fraud_score !== undefined ? 'ok' : 'error',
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
    bestAsn,
    bestOrg,
    bestCoords,
    bestTimezone,
    bestRegion,
    bestCity,
  };
}
