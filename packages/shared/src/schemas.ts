import { Type, type Static, type TSchema } from '@sinclair/typebox';

const Nullable = <T extends TSchema>(schema: T) => Type.Union([schema, Type.Null()]);

export const IspCategorySchema = Type.Union([
  Type.Literal('residential'), // 家宽
  Type.Literal('business'),    // 商业
  Type.Literal('hosting'),     // 机房
  Type.Literal('mobile'),      // 移动
  Type.Literal('education'),   // 教育
  Type.Literal('government'),  // 政府
  Type.Literal('unknown'),     // 未知 / -
]);
export type IspCategory = Static<typeof IspCategorySchema>;

export const RiskLevelSchema = Type.Union([
  Type.Literal('very_low'),
  Type.Literal('low'),
  Type.Literal('medium'),
  Type.Literal('high'),
  Type.Literal('critical'),
  Type.Literal('unknown'),
]);
export type RiskLevel = Static<typeof RiskLevelSchema>;

export const UnlockStatusSchema = Type.Union([
  Type.Literal('unlocked'),
  Type.Literal('originals_only'),
  Type.Literal('blocked'),
  Type.Literal('reachable'),
  Type.Literal('unreachable'),
  Type.Literal('unknown'),
]);
export type UnlockStatus = Static<typeof UnlockStatusSchema>;

const SourceStatusSchema = Type.Union([
  Type.Literal('ok'),
  Type.Literal('no_key'),
  Type.Literal('error'),
  Type.Literal('skipped'),
]);

export const BasicInfoSchema = Type.Object({
  ip: Type.String(),
  version: Type.Union([Type.Literal(4), Type.Literal(6)]),
  asn: Nullable(Type.String()),
  asOrg: Nullable(Type.String()),
  registrationCountryCode: Nullable(Type.String()),
  registrationCountry: Type.String(),
  usageCountryCode: Nullable(Type.String()),
  usageCountry: Type.String(),
  region: Nullable(Type.String()),
  city: Nullable(Type.String()),
  latitude: Nullable(Type.Number()),
  longitude: Nullable(Type.Number()),
  timezone: Nullable(Type.String()),
  isNative: Nullable(Type.Boolean()),
  nativeLabel: Type.Union([
    Type.Literal('native'),
    Type.Literal('broadcast'),
    Type.Literal('unknown'),
  ]),
  cidr: Nullable(Type.String()),
  rir: Nullable(Type.String()),
  rdns: Nullable(Type.String()),
});
export type BasicInfo = Static<typeof BasicInfoSchema>;

export const GeoCompareItemSchema = Type.Object({
  source: Type.String(),
  countryCode: Nullable(Type.String()),
  country: Nullable(Type.String()),
  region: Nullable(Type.String()),
  city: Nullable(Type.String()),
  asn: Nullable(Type.String()),
  org: Nullable(Type.String()),
  latencyMs: Nullable(Type.Number()),
  status: SourceStatusSchema,
});
export type GeoCompareItem = Static<typeof GeoCompareItemSchema>;

export const IspSourceRowSchema = Type.Object({
  source: Type.String(),
  usageType: IspCategorySchema,
  companyType: IspCategorySchema,
  rawUsage: Nullable(Type.String()),
  rawCompany: Nullable(Type.String()),
  status: SourceStatusSchema,
});
export type IspSourceRow = Static<typeof IspSourceRowSchema>;

export const RiskSourceRowSchema = Type.Object({
  source: Type.String(),
  score: Nullable(Type.Number({ minimum: 0, maximum: 100 })),
  displayValue: Type.String(),
  level: RiskLevelSchema,
  status: SourceStatusSchema,
});
export type RiskSourceRow = Static<typeof RiskSourceRowSchema>;

export const RiskFlagsSchema = Type.Object({
  proxy: Nullable(Type.Boolean()),
  vpn: Nullable(Type.Boolean()),
  tor: Nullable(Type.Boolean()),
  datacenter: Nullable(Type.Boolean()),
  relay: Nullable(Type.Boolean()),
  crawler: Nullable(Type.Boolean()),
  abuser: Nullable(Type.Boolean()),
  bogon: Nullable(Type.Boolean()),
});
export type RiskFlags = Static<typeof RiskFlagsSchema>;

export const DnsblEntrySchema = Type.Object({
  zone: Type.String(),
  name: Type.String(),
  listed: Type.Boolean(),
  code: Nullable(Type.String()),
  weight: Type.Number(),
});
export type DnsblEntry = Static<typeof DnsblEntrySchema>;

export const DnsblSummarySchema = Type.Object({
  checked: Type.Number(),
  listedCount: Type.Number(),
  entries: Type.Array(DnsblEntrySchema),
});
export type DnsblSummary = Static<typeof DnsblSummarySchema>;

export const PuritySummarySchema = Type.Object({
  riskIndex: Type.Number({ minimum: 0, maximum: 100 }),
  purityScore: Type.Number({ minimum: 0, maximum: 100 }),
  level: RiskLevelSchema,
  breakdown: Type.Object({
    apiRiskAvg: Type.Number(),
    dnsblPenalty: Type.Number(),
    typePenalty: Type.Number(),
    broadcastPenalty: Type.Number(),
  }),
});
export type PuritySummary = Static<typeof PuritySummarySchema>;

export const ServiceUnlockItemSchema = Type.Object({
  id: Type.String(),
  name: Type.String(),
  category: Type.Union([
    Type.Literal('ai'),
    Type.Literal('streaming'),
    Type.Literal('social'),
    Type.Literal('other'),
  ]),
  status: UnlockStatusSchema,
  region: Nullable(Type.String()),
  detail: Nullable(Type.String()),
  latencyMs: Nullable(Type.Number()),
  mode: Type.Union([
    Type.Literal('agent'),
    Type.Literal('server'),
    Type.Literal('client_latency'),
  ]),
});
export type ServiceUnlockItem = Static<typeof ServiceUnlockItemSchema>;

export const MailProbeItemSchema = Type.Object({
  provider: Type.String(),
  host: Type.String(),
  port25Open: Type.Boolean(),
  banner: Nullable(Type.String()),
  latencyMs: Nullable(Type.Number()),
});
export type MailProbeItem = Static<typeof MailProbeItemSchema>;

export const RequestMetaSchema = Type.Object({
  clientIp: Type.String(),
  remoteIp: Type.String(),
  hasProxyHeaderLeak: Type.Boolean(),
  proxyHeaders: Type.Record(Type.String(), Type.String()),
  forwardedChain: Type.Array(Type.String()),
  ja3: Nullable(Type.String()),
  ja4: Nullable(Type.String()),
  acceptLanguage: Type.String(),
  userAgent: Type.String(),
});
export type RequestMeta = Static<typeof RequestMetaSchema>;

export const ProbeReportSchema = Type.Object({
  id: Type.Optional(Type.String()),
  label: Type.Optional(Type.String()),
  createdAt: Type.String(),
  sourceMode: Type.Union([
    Type.Literal('web'),
    Type.Literal('search'),
    Type.Literal('agent'),
    Type.Literal('demo'),
  ]),
  cached: Type.Boolean(),
  durationMs: Type.Number(),
  basic: BasicInfoSchema,
  geoCompare: Type.Array(GeoCompareItemSchema),
  ispMatrix: Type.Array(IspSourceRowSchema),
  riskScores: Type.Array(RiskSourceRowSchema),
  riskFlags: RiskFlagsSchema,
  dnsbl: DnsblSummarySchema,
  purity: PuritySummarySchema,
  unlocks: Type.Array(ServiceUnlockItemSchema),
  mail: Type.Optional(Type.Array(MailProbeItemSchema)),
  requestMeta: Type.Optional(RequestMetaSchema),
});
export type ProbeReport = Static<typeof ProbeReportSchema>;

export const AgentSubmitSchema = Type.Object({
  ip: Type.Optional(Type.String({ minLength: 3, maxLength: 64 })),
  label: Type.Optional(Type.String({ maxLength: 80 })),
  unlocks: Type.Optional(Type.Array(ServiceUnlockItemSchema, { maxItems: 30 })),
  mail: Type.Optional(Type.Array(MailProbeItemSchema, { maxItems: 20 })),
  agentVersion: Type.Optional(Type.String({ maxLength: 32 })),
});
export type AgentSubmitPayload = Static<typeof AgentSubmitSchema>;

export const PublicConfigSchema = Type.Object({
  publicUrl: Type.String(),
  dnsLeakEnabled: Type.Boolean(),
  dnsLeakDomain: Nullable(Type.String()),
  enableServerSelfUnlock: Type.Boolean(),
  echoEndpoints: Type.Object({
    ipv4: Nullable(Type.String()),
    ipv6: Nullable(Type.String()),
    cn: Nullable(Type.String()),
    cf: Nullable(Type.String()),
  }),
  configuredProviders: Type.Array(Type.String()),
});
export type PublicConfig = Static<typeof PublicConfigSchema>;
