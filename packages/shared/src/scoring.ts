import type {
  AiReasonCode,
  AiServiceId,
  AiServiceStability,
  AiStabilityStatus,
  AiStabilitySummary,
  BasicInfo,
  DeveloperVerdict,
  DnsblSummary,
  GeoCompareItem,
  IspCategory,
  IspSourceRow,
  PuritySummary,
  RiskFlagEvidence,
  RiskFlags,
  RiskLevel,
  RiskSourceRow,
  ServiceUnlockItem,
} from './schemas.ts';

export const ISP_CATEGORY_LABEL: Record<IspCategory, string> = {
  residential: '家宽',
  business: '商业',
  hosting: '机房',
  mobile: '移动',
  education: '教育',
  government: '政府',
  unknown: '-',
};

export const ISP_CATEGORY_LABEL_EN: Record<IspCategory, string> = {
  residential: 'Residential',
  business: 'Business',
  hosting: 'Datacenter',
  mobile: 'Mobile',
  education: 'Education',
  government: 'Gov',
  unknown: '-',
};

export const RISK_LEVEL_LABEL: Record<RiskLevel, string> = {
  very_low: '极低风险',
  low: '低风险',
  medium: '中风险',
  high: '高风险',
  critical: '极高风险',
  unknown: '未知',
};

export const RISK_LEVEL_LABEL_EN: Record<RiskLevel, string> = {
  very_low: 'Very Low',
  low: 'Low',
  medium: 'Medium',
  high: 'High',
  critical: 'Critical',
  unknown: 'Unknown',
};

// ASN-level scores (ipapi) carry lower weight than per-IP reputation scores when IP-level sources exist.
const RISK_SOURCE_WEIGHT: Record<string, number> = {
  AbuseIPDB: 1.0,
  ipdata: 1.0,
  IP2Location: 1.0,
  Scamalytics: 0.9,
  'DB-IP': 0.8,
  ipapi: 0.5,
};

export function classifyIspCategory(raw: string | null | undefined): IspCategory {
  if (!raw) return 'unknown';
  const s = raw.toLowerCase().trim();
  if (!s || s === '-' || s === 'unknown') return 'unknown';
  if (/(fixed line|residential|isp|consumer|broadband|cable|dsl|fiber|home)/.test(s)) {
    return 'residential';
  }
  if (/(mobile|cellular|wireless|3g|4g|5g|mob)/.test(s)) {
    return 'mobile';
  }
  if (/(hosting|data\s?center|dch|cloud|server|colocation|cdn|transit|vpn|proxy)/.test(s)) {
    return 'hosting';
  }
  if (/(edu|university|academic|school|research)/.test(s)) {
    return 'education';
  }
  if (/(gov|military|mil|public sector)/.test(s)) {
    return 'government';
  }
  if (/(business|commercial|com|corporate|enterprise|company|organization)/.test(s)) {
    return 'business';
  }
  return 'unknown';
}

export function scoreToRiskLevel(score: number | null | undefined): RiskLevel {
  if (score === null || score === undefined || Number.isNaN(score)) return 'unknown';
  if (score <= 2) return 'very_low';
  if (score <= 24) return 'low';
  if (score <= 55) return 'medium';
  if (score <= 79) return 'high';
  return 'critical';
}

function isSingleSourceAlert(
  flag: keyof RiskFlags,
  flags: RiskFlags,
  evidence?: RiskFlagEvidence
): { positive: string[]; total: number } | null {
  if (flags[flag] === true) return null;
  const item = evidence?.[flag];
  if (item && item.positive.length === 1 && item.total >= 3) {
    return item;
  }
  return null;
}

function formatEvidenceSuffix(
  flag: keyof RiskFlags,
  evidence?: RiskFlagEvidence
): string {
  const item = evidence?.[flag];
  if (!item || item.positive.length === 0) return '';
  return ` (${item.positive.join(' / ')} · ${item.positive.length}/${item.total})`;
}

export function computePuritySummary(input: {
  riskScores: RiskSourceRow[];
  dnsbl: DnsblSummary;
  ispMatrix: IspSourceRow[];
  riskFlags: RiskFlags;
  riskFlagEvidence?: RiskFlagEvidence;
  isNative: boolean | null;
}): PuritySummary {
  const validRows = input.riskScores.filter(
    (r): r is RiskSourceRow & { score: number } =>
      typeof r.score === 'number' && Number.isFinite(r.score)
  );

  let apiRiskAvg = 10;
  if (validRows.length > 0) {
    let weightedSum = 0;
    let totalWeight = 0;
    for (const row of validRows) {
      const w = RISK_SOURCE_WEIGHT[row.source] ?? 0.8;
      weightedSum += row.score * w;
      totalWeight += w;
    }
    apiRiskAvg = Math.round((weightedSum / totalWeight) * 10) / 10;
  }

  const dnsblRaw = input.dnsbl.entries
    .filter((e) => e.listed)
    .reduce((sum, e) => sum + e.weight, 0);
  const dnsblPenalty = Math.min(100, dnsblRaw);

  // Determine dominant ISP usage type
  const counts: Partial<Record<IspCategory, number>> = {};
  for (const row of input.ispMatrix) {
    if (row.usageType !== 'unknown') {
      counts[row.usageType] = (counts[row.usageType] ?? 0) + 1;
    }
  }
  const dominantType =
    (Object.entries(counts).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0))[0]?.[0] as
      | IspCategory
      | undefined) ?? 'unknown';

  const hasSingleSourceAnonymizer = Boolean(
    isSingleSourceAlert('vpn', input.riskFlags, input.riskFlagEvidence) ||
      isSingleSourceAlert('proxy', input.riskFlags, input.riskFlagEvidence)
  );

  let typePenalty = 15;
  if (input.riskFlags.tor || input.riskFlags.proxy || input.riskFlags.vpn) {
    typePenalty = 75;
  } else if (dominantType === 'residential') {
    typePenalty = 5;
  } else if (dominantType === 'mobile') {
    typePenalty = 10;
  } else if (dominantType === 'business' || dominantType === 'education') {
    typePenalty = 15;
  } else if (dominantType === 'hosting' || input.riskFlags.datacenter) {
    typePenalty = 35;
  }

  if (hasSingleSourceAnonymizer) {
    typePenalty = Math.max(typePenalty, 35);
  }

  const broadcastPenalty = input.isNative === false ? 15 : 0;

  const weighted =
    0.45 * apiRiskAvg + 0.25 * dnsblPenalty + 0.2 * typePenalty + 0.1 * broadcastPenalty;
  const riskIndex = Math.max(0, Math.min(100, Math.round(weighted)));
  const purityScore = Math.max(0, Math.min(100, 100 - riskIndex));

  return {
    riskIndex,
    purityScore,
    level: scoreToRiskLevel(riskIndex),
    breakdown: {
      apiRiskAvg,
      dnsblPenalty,
      typePenalty,
      broadcastPenalty,
    },
  };
}

export function buildDeveloperVerdict(input: {
  basic: BasicInfo;
  geoCompare: GeoCompareItem[];
  ispMatrix: IspSourceRow[];
  riskScores: RiskSourceRow[];
  riskFlags: RiskFlags;
  riskFlagEvidence?: RiskFlagEvidence;
  dnsbl: DnsblSummary;
}): DeveloperVerdict {
  const redFlags: string[] = [];
  const cautionFlags: string[] = [];
  const cleanSignals: string[] = [];

  // 1. Check consensus-confirmed proxy / VPN / Tor / Abuser / DNSBL signals
  if (input.riskFlags.tor) {
    redFlags.push(`命中 Tor 匿名出口节点${formatEvidenceSuffix('tor', input.riskFlagEvidence)}`);
  }
  if (input.riskFlags.vpn) {
    redFlags.push(`被风控库标记为 VPN 节点${formatEvidenceSuffix('vpn', input.riskFlagEvidence)}`);
  }
  if (input.riskFlags.proxy) {
    redFlags.push(
      `被风控库标记为代理服务器 (Proxy)${formatEvidenceSuffix('proxy', input.riskFlagEvidence)}`
    );
  }
  if (input.riskFlags.abuser) {
    redFlags.push(
      `存在历史恶意滥用或攻击记录${formatEvidenceSuffix('abuser', input.riskFlagEvidence)}`
    );
  }

  // Single-source alerts when 3+ providers evaluated the flag (surfaced as caution, not hard dirty)
  const singleVpn = isSingleSourceAlert('vpn', input.riskFlags, input.riskFlagEvidence);
  if (singleVpn) {
    cautionFlags.push(
      `单源预警：${singleVpn.positive[0]} 标记为 VPN (${singleVpn.positive.length}/${singleVpn.total} 源命中)`
    );
  }
  const singleProxy = isSingleSourceAlert('proxy', input.riskFlags, input.riskFlagEvidence);
  if (singleProxy) {
    cautionFlags.push(
      `单源预警：${singleProxy.positive[0]} 标记为代理 (${singleProxy.positive.length}/${singleProxy.total} 源命中)`
    );
  }
  const singleAbuser = isSingleSourceAlert('abuser', input.riskFlags, input.riskFlagEvidence);
  if (singleAbuser) {
    cautionFlags.push(
      `单源预警：${singleAbuser.positive[0]} 存在滥用标记 (${singleAbuser.positive.length}/${singleAbuser.total} 源命中)`
    );
  }

  if (input.dnsbl.listedCount > 0) {
    const listedNames = input.dnsbl.entries
      .filter((e) => e.listed)
      .slice(0, 3)
      .map((e) => e.name)
      .join(', ');
    redFlags.push(`命中 ${input.dnsbl.listedCount} 组黑名单 (${listedNames})`);
  } else if (input.dnsbl.checked > 0) {
    cleanSignals.push(`${input.dnsbl.checked} 组有效 DNSBL 黑名单零命中`);
  }

  // 2. Check high risk scores from configured active providers
  const highRiskProviders = input.riskScores.filter(
    (r) => r.status === 'ok' && r.score !== null && r.score >= 50
  );
  for (const hr of highRiskProviders) {
    redFlags.push(`${hr.source} 风险评分偏高 (${hr.score})`);
  }
  const lowRiskProviders = input.riskScores.filter(
    (r) => r.status === 'ok' && r.score !== null && r.score <= 15
  );
  if (lowRiskProviders.length > 0 && highRiskProviders.length === 0) {
    cleanSignals.push(`${lowRiskProviders.map((p) => p.source).join(' / ')} 评分安全`);
  }

  // 3. Location consistency across GeoIP providers (anti-"送中"/region drift)
  const validGeoCodes = [
    ...new Set(
      input.geoCompare
        .filter((g) => g.status === 'ok' && g.countryCode)
        .map((g) => g.countryCode!)
    ),
  ];
  const locationConsistent = validGeoCodes.length <= 1;
  const okGeoCount = input.geoCompare.filter((g) => g.status === 'ok' && g.countryCode).length;
  const cityPart = [input.basic.region, input.basic.city].filter(Boolean).join(', ');
  const locationSummary = locationConsistent
    ? `${input.basic.usageCountry}${cityPart ? ` · ${cityPart}` : ''}${okGeoCount > 1 ? `（${okGeoCount} 源一致）` : ''}`
    : `存在定位漂移：多源返回 ${validGeoCodes.join(' / ')}`;

  if (!locationConsistent) {
    cautionFlags.push(`多源归属地不一致 (${validGeoCodes.join(' / ')})`);
  } else if (okGeoCount >= 2) {
    cleanSignals.push(`${okGeoCount} 个地理库定位一致`);
  }

  // 4. Native vs Broadcast note (informational, not a dirty red flag by itself)
  if (input.basic.nativeLabel === 'native') {
    cleanSignals.push('原生本土 IP');
  } else if (input.basic.nativeLabel === 'broadcast') {
    cleanSignals.push(
      `广播 IP（${input.basic.registrationCountry} 注册 → ${input.basic.usageCountry} 使用）`
    );
  }

  // 5. Determine IP Kind
  const counts: Partial<Record<IspCategory, number>> = {};
  for (const row of input.ispMatrix) {
    if (row.usageType !== 'unknown') {
      counts[row.usageType] = (counts[row.usageType] ?? 0) + 1;
    }
  }
  const dominant =
    (Object.entries(counts).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0))[0]?.[0] as
      | IspCategory
      | undefined) ?? 'unknown';

  let ipKind: DeveloperVerdict['ipKind'] = 'unknown';
  let ipKindLabel = '未知类型';
  if (input.riskFlags.tor || input.riskFlags.vpn || input.riskFlags.proxy) {
    ipKind = 'proxy_vpn';
    ipKindLabel = input.riskFlags.tor ? 'Tor 出口' : 'VPN / 代理';
  } else if (dominant === 'hosting' || input.riskFlags.datacenter) {
    ipKind = 'datacenter';
    ipKindLabel = '机房 IDC';
  } else if (dominant === 'residential') {
    ipKind = 'residential';
    ipKindLabel = '家宽住宅';
  } else if (dominant === 'mobile') {
    ipKind = 'mobile';
    ipKindLabel = '移动网络';
  } else if (dominant === 'business' || dominant === 'education' || dominant === 'government') {
    ipKind = 'business';
    ipKindLabel = '商业 / 机构';
  }

  // 6. Final 3-state developer verdict
  const hasSeverePollution =
    Boolean(
      input.riskFlags.tor ||
        input.riskFlags.vpn ||
        input.riskFlags.proxy ||
        input.riskFlags.abuser
    ) ||
    input.dnsbl.listedCount > 0 ||
    highRiskProviders.length > 0;

  const hasSingleSourceCaution = Boolean(singleVpn || singleProxy || singleAbuser);

  let status: DeveloperVerdict['status'] = 'clean';
  let headline = '干净可用 · 无代理与滥用记录';

  if (hasSeverePollution) {
    status = 'dirty';
    headline = '命中风控污染 · 易触发验证码或账号限制';
  } else if (hasSingleSourceCaution && !locationConsistent) {
    status = 'caution';
    headline = '存在单源风控预警与定位漂移 · 建议交叉复核';
  } else if (hasSingleSourceCaution) {
    status = 'caution';
    headline = '存在单源风控预警 · 建议结合实测复核';
  } else if (!locationConsistent) {
    status = 'caution';
    headline = '存在定位漂移 · 调用地区限制 API 需留意';
  } else if (ipKind === 'datacenter') {
    status = 'clean';
    headline = '纯净机房 IP · 适合开发、部署与常规 API 调用';
  } else if (ipKind === 'residential' || ipKind === 'mobile') {
    status = 'clean';
    headline = '优质干净家宽 · 适合高风控 AI 与敏感账号环境';
  }

  return {
    status,
    headline,
    ipKind,
    ipKindLabel,
    locationConsistent,
    locationSummary,
    redFlags: [...redFlags, ...cautionFlags],
    cleanSignals,
  };
}

// Regions officially unsupported or geo-blocked for each AI developer platform
const CLAUDE_BLOCKED_REGIONS = new Set([
  'CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'CU', 'SY', 'AF', 'VE',
]);
const GEMINI_BLOCKED_REGIONS = new Set([
  'CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'CU', 'SY',
]);
const CODEX_BLOCKED_REGIONS = new Set([
  'CN', 'HK', 'MO', 'RU', 'BY', 'KP', 'IR', 'CU', 'SY', 'AF', 'VE',
]);

export function evaluateAiStability(input: {
  basic: BasicInfo;
  geoCompare: GeoCompareItem[];
  riskScores: RiskSourceRow[];
  riskFlags: RiskFlags;
  riskFlagEvidence?: RiskFlagEvidence;
  dnsbl: DnsblSummary;
  ipKind: DeveloperVerdict['ipKind'];
  unlocks?: ServiceUnlockItem[];
  clientUnlocks?: ServiceUnlockItem[];
  webrtcLeaked?: boolean;
}): AiStabilitySummary {
  const usageCC = input.basic.usageCountryCode?.toUpperCase() ?? null;
  const okGeoCountries = input.geoCompare
    .filter((g) => g.status === 'ok' && g.countryCode)
    .map((g) => g.countryCode!.toUpperCase());
  const uniqueGeoCountries = [...new Set(okGeoCountries)];
  const locationConsistent = uniqueGeoCountries.length <= 1;

  const isTor = Boolean(input.riskFlags.tor);
  const isProxyVpn = Boolean(input.riskFlags.vpn || input.riskFlags.proxy);
  const hasHighRiskScore = input.riskScores.some(
    (r) => r.status === 'ok' && r.score !== null && r.score >= 50
  );
  const hasAbuse = Boolean(input.riskFlags.abuser) || input.dnsbl.listedCount > 0 || hasHighRiskScore;
  const hasSingleSourceAlert = Boolean(
    isSingleSourceAlert('vpn', input.riskFlags, input.riskFlagEvidence) ||
      isSingleSourceAlert('proxy', input.riskFlags, input.riskFlagEvidence) ||
      isSingleSourceAlert('abuser', input.riskFlags, input.riskFlagEvidence)
  );
  const isDatacenter = input.ipKind === 'datacenter' || Boolean(input.riskFlags.datacenter);
  const isResidentialOrMobile = input.ipKind === 'residential' || input.ipKind === 'mobile';

  const findUnlock = (ids: string[], list?: ServiceUnlockItem[]) =>
    list?.find((item) => ids.includes(item.id));

  const assessOne = (
    id: AiServiceId,
    name: 'Claude' | 'Gemini' | 'Codex',
    blockedRegions: Set<string>,
    unlockIds: string[]
  ): AiServiceStability => {
    const activeProbe = findUnlock(unlockIds, input.unlocks);
    const clientProbe = findUnlock(unlockIds, input.clientUnlocks);
    const driftedToBlocked = uniqueGeoCountries.some((cc) => blockedRegions.has(cc));

    let status: AiStabilityStatus = 'stable';
    let reasonCode: AiReasonCode = isResidentialOrMobile ? 'clean_residential' : 'clean_network';

    if (usageCC && blockedRegions.has(usageCC)) {
      status = 'blocked';
      reasonCode = 'unsupported_region';
    } else if (activeProbe && activeProbe.mode !== 'client_latency' && activeProbe.status === 'blocked') {
      status = 'blocked';
      reasonCode = 'probe_blocked';
    } else if (isTor) {
      status = 'blocked';
      reasonCode = 'tor_exit';
    } else if (isProxyVpn) {
      status = 'blocked';
      reasonCode = 'proxy_vpn';
    } else if (hasAbuse) {
      status = 'blocked';
      reasonCode = 'abuse_or_dnsbl';
    } else if (driftedToBlocked) {
      status = 'caution';
      reasonCode = 'geo_drift_restricted';
    } else if (clientProbe && clientProbe.status === 'unreachable') {
      status = 'caution';
      reasonCode = 'unreachable';
    } else if (hasSingleSourceAlert) {
      status = 'caution';
      reasonCode = 'single_source_alert';
    } else if (!locationConsistent) {
      status = 'caution';
      reasonCode = 'geo_drift';
    } else if (input.webrtcLeaked) {
      status = 'caution';
      reasonCode = 'webrtc_leak';
    } else if (isDatacenter) {
      if (id === 'claude') {
        status = 'caution';
        reasonCode = 'datacenter_strict';
      } else if (id === 'codex') {
        status = 'caution';
        reasonCode = 'datacenter_moderate';
      } else {
        // Gemini tolerates clean non-abused cloud/datacenter IPs in supported regions
        status = 'stable';
        reasonCode = 'clean_datacenter';
      }
    }

    return { id, name, status, reasonCode };
  };

  const services: AiServiceStability[] = [
    assessOne('claude', 'Claude', CLAUDE_BLOCKED_REGIONS, ['claude']),
    assessOne('gemini', 'Gemini', GEMINI_BLOCKED_REGIONS, ['gemini']),
    assessOne('codex', 'Codex', CODEX_BLOCKED_REGIONS, ['codex', 'chatgpt']),
  ];

  let overall: AiStabilityStatus = 'caution';
  if (services.every((s) => s.status === 'stable')) {
    overall = 'stable';
  } else if (services.every((s) => s.status === 'blocked')) {
    overall = 'blocked';
  }

  return { overall, services };
}
