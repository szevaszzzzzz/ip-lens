import type {
  DnsblSummary,
  IspCategory,
  IspSourceRow,
  PuritySummary,
  RiskFlags,
  RiskLevel,
  RiskSourceRow,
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

export const RISK_LEVEL_LABEL: Record<RiskLevel, string> = {
  very_low: '极低风险',
  low: '低风险',
  medium: '中风险',
  high: '高风险',
  critical: '极高风险',
  unknown: '未知',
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

export function computePuritySummary(input: {
  riskScores: RiskSourceRow[];
  dnsbl: DnsblSummary;
  ispMatrix: IspSourceRow[];
  riskFlags: RiskFlags;
  isNative: boolean | null;
}): PuritySummary {
  const validScores = input.riskScores
    .map((r) => r.score)
    .filter((n): n is number => typeof n === 'number' && Number.isFinite(n));

  const apiRiskAvg =
    validScores.length > 0
      ? Math.round((validScores.reduce((a, b) => a + b, 0) / validScores.length) * 10) / 10
      : 10;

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
    (Object.entries(counts).sort((a, b) => (b[1] ?? 0) - (a[1] ?? 0))[0]?.[0] as IspCategory | undefined) ??
    'unknown';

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
