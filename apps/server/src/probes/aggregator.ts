import {
  computePuritySummary,
  countryNameZh,
  type BasicInfo,
  type DnsblSummary,
  type GeoCompareItem,
  type ProbeReport,
  type RequestMeta,
  type ServiceUnlockItem,
} from '@ip-lens/shared';
import { getIpVersion } from '../utils/ip.ts';
import { probeDnsbl, probeRdns } from './dnsbl.ts';
import { lookupMaxMind } from './maxmind.ts';
import { probeAllProviders, type ProviderBundle } from './providers.ts';
import { probeRdap, type RdapResult } from './rdap.ts';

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
    requestMeta?: RequestMeta;
    unlocks?: ServiceUnlockItem[];
    callbacks?: StreamCallbacks;
  }
): Promise<ProbeReport> {
  const startedAt = Date.now();
  const version = getIpVersion(ip) === 6 ? 6 : 4;
  const maxmindLocal = lookupMaxMind(ip);

  if (maxmindLocal.ok) {
    options.callbacks?.onStage?.('local_geo', maxmindLocal);
  }

  const rdapPromise = probeRdap(ip).then((res) => {
    options.callbacks?.onStage?.('rdap', res);
    return res;
  });

  const rdnsPromise = probeRdns(ip);

  const dnsblPromise = probeDnsbl(ip).then((res) => {
    options.callbacks?.onStage?.('dnsbl', res);
    return res;
  });

  const providersPromise = probeAllProviders(ip).then((res) => {
    options.callbacks?.onStage?.('providers', res);
    return res;
  });

  const [rdap, rdns, dnsbl, providers]: [RdapResult, string | null, DnsblSummary, ProviderBundle] =
    await Promise.all([rdapPromise, rdnsPromise, dnsblPromise, providersPromise]);

  const geoCompare: GeoCompareItem[] = [];
  if (maxmindLocal.ok) {
    geoCompare.push({
      source: 'MaxMind (本地)',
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
  const registrationCountryCode = rdap.countryCode ?? usageCountryCode;

  let isNative: boolean | null = null;
  let nativeLabel: 'native' | 'broadcast' | 'unknown' = 'unknown';
  if (rdap.countryCode && usageCountryCode) {
    isNative = rdap.countryCode === usageCountryCode;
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
    isNative,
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
    dnsbl,
    purity,
    unlocks: options.unlocks ?? [],
    requestMeta: options.requestMeta,
  };

  options.callbacks?.onStage?.('complete', report);
  return report;
}
