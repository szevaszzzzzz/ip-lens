import {
  buildDeveloperVerdict,
  computePuritySummary,
  countryNameZh,
  evaluateAiStability,
  type BasicInfo,
  type DnsblSummary,
  type GeoCompareItem,
  type ProbeReport,
  type RequestMeta,
  type ServiceUnlockItem,
} from '@ip-lens/shared';
import { config } from '../config.ts';
import { SingleflightCache } from '../db/store.ts';
import { getIpVersion } from '../utils/ip.ts';
import { probeDnsbl, probeRdns } from './dnsbl.ts';
import { lookupMaxMind } from './maxmind.ts';
import { probeAllProviders, type ProviderBundle } from './providers.ts';
import { probeRdap, type RdapResult } from './rdap.ts';

// Layered per-source caches honoring distinct .env TTLs:
// - RDAP & rDNS: CACHE_TTL_GEO_SEC (default 24h)
// - External threat/Geo APIs: CACHE_TTL_RISK_SEC (default 6h)
// - Live UDP DNSBL: CACHE_TTL_DNSBL_SEC (default 30m)
const rdapCache = new SingleflightCache<RdapResult>(4000, config.cacheTtlGeoMs);
const rdnsCache = new SingleflightCache<{ ptr: string | null }>(4000, config.cacheTtlGeoMs);
const dnsblCache = new SingleflightCache<DnsblSummary>(4000, config.cacheTtlDnsblMs);
const providersCache = new SingleflightCache<ProviderBundle>(4000, config.cacheTtlRiskMs);

export function clearProviderLayerCache(): void {
  providersCache.clear();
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

export interface StreamCallbacks {
  onStage?: (stage: string, payload: unknown) => void;
}

export async function runFullIpProbe(
  ip: string,
  options: {
    sourceMode: 'web' | 'search' | 'agent';
    forceRefresh?: boolean;
    requestMeta?: RequestMeta;
    unlocks?: ServiceUnlockItem[];
    callbacks?: StreamCallbacks;
  }
): Promise<ProbeReport> {
  const startedAt = Date.now();
  const version = getIpVersion(ip) === 6 ? 6 : 4;
  const force = Boolean(options.forceRefresh);
  const maxmindLocal = lookupMaxMind(ip);

  if (maxmindLocal.ok) {
    options.callbacks?.onStage?.('local_geo', maxmindLocal);
  }

  const rdapPromise = (
    force
      ? probeRdap(ip).then((val) => {
          rdapCache.set(ip, val, config.cacheTtlGeoMs);
          return val;
        })
      : rdapCache.getOrSet(ip, config.cacheTtlGeoMs, () => probeRdap(ip)).then((r) => r.value)
  ).then((res) => {
    options.callbacks?.onStage?.('rdap', res);
    return res;
  });

  const rdnsPromise = force
    ? probeRdns(ip).then((ptr) => {
        rdnsCache.set(ip, { ptr }, config.cacheTtlGeoMs);
        return ptr;
      })
    : rdnsCache
        .getOrSet(ip, config.cacheTtlGeoMs, async () => ({ ptr: await probeRdns(ip) }))
        .then((r) => r.value.ptr);

  const dnsblPromise = (
    force
      ? probeDnsbl(ip).then((val) => {
          dnsblCache.set(ip, val, config.cacheTtlDnsblMs);
          return val;
        })
      : dnsblCache.getOrSet(ip, config.cacheTtlDnsblMs, () => probeDnsbl(ip)).then((r) => r.value)
  ).then((res) => {
    options.callbacks?.onStage?.('dnsbl', res);
    return res;
  });

  const providersPromise = (
    force
      ? probeAllProviders(ip).then((val) => {
          providersCache.set(ip, val, config.cacheTtlRiskMs);
          return val;
        })
      : providersCache
          .getOrSet(ip, config.cacheTtlRiskMs, () => probeAllProviders(ip))
          .then((r) => r.value)
  ).then((res) => {
    options.callbacks?.onStage?.('providers', res);
    return res;
  });

  const [rdap, rdns, dnsbl, providers]: [RdapResult, string | null, DnsblSummary, ProviderBundle] =
    await Promise.all([rdapPromise, rdnsPromise, dnsblPromise, providersPromise]);

  const geoCompare: GeoCompareItem[] = [];
  if (maxmindLocal.ok) {
    geoCompare.push({
      source: maxmindLocal.sourceLabel,
      countryCode: maxmindLocal.countryCode,
      country: countryNameZh(maxmindLocal.countryCode, maxmindLocal.country ?? '-'),
      region: maxmindLocal.region,
      city: maxmindLocal.city,
      asn: maxmindLocal.asn,
      org: maxmindLocal.org,
      latencyMs: 1,
      status: 'ok',
    });
  }
  geoCompare.push(...providers.geoItems);

  const usageCountryCode = majorityVote([
    maxmindLocal.countryCode,
    ...providers.geoItems.map((g) => g.countryCode),
  ]);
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
    asn: maxmindLocal.asn ?? providers.bestAsn,
    asOrg: maxmindLocal.org ?? providers.bestOrg ?? rdap.name,
    registrationCountryCode,
    registrationCountry: countryNameZh(registrationCountryCode),
    usageCountryCode,
    usageCountry: countryNameZh(usageCountryCode),
    region: maxmindLocal.region ?? providers.bestRegion,
    city: maxmindLocal.city ?? providers.bestCity,
    latitude: maxmindLocal.latitude ?? providers.bestCoords?.lat ?? null,
    longitude: maxmindLocal.longitude ?? providers.bestCoords?.lon ?? null,
    timezone: maxmindLocal.timezone ?? providers.bestTimezone,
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

  const report: ProbeReport = {
    createdAt: new Date().toISOString(),
    sourceMode: options.sourceMode,
    cached: false,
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

  options.callbacks?.onStage?.('complete', report);
  return report;
}
