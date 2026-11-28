import { useMemo, useState } from 'react';
import { Link } from '@tanstack/react-router';
import { Check, ChevronDown, ChevronUp, Copy } from 'lucide-react';
import {
  countryFlag,
  countryName,
  evaluateAiStability,
  type ProbeReport,
  type PublicConfig,
  type ServiceUnlockItem,
} from '@ip-lens/shared';
import type { RecentReportItem } from '../lib/api';
import {
  formatGeoSourceName,
  formatServiceUnlockDetail,
  getAiOverallHeadline,
  getAiReasonLabel,
  getAiStatusLabel,
  getIspCategoryLabel,
  getRiskLevelLabel,
  useI18n,
} from '../lib/i18n';
import type {
  BrowserFingerprintResult,
  ConsistencyCheckResult,
  DnsLeakProbeResult,
  RouteEchoResult,
  WebRtcLeakResult,
} from '../probes/browserProbes';
import { ServiceLogo } from './ServiceLogos';

export function TechnicalDetailsGrid({
  report,
  cfg,
  isSelfMode,
  webrtc,
  consistency,
  routes,
  dnsLeak,
  fingerprint,
  clientUnlocks,
  loadingClientUnlocks,
  recentReports,
  detailsRef,
  agentRef,
}: {
  report: ProbeReport;
  cfg?: PublicConfig;
  isSelfMode?: boolean;
  webrtc?: WebRtcLeakResult;
  consistency?: ConsistencyCheckResult;
  routes?: RouteEchoResult[];
  dnsLeak?: DnsLeakProbeResult;
  fingerprint?: BrowserFingerprintResult;
  clientUnlocks?: ServiceUnlockItem[];
  loadingClientUnlocks?: boolean;
  recentReports: RecentReportItem[];
  detailsRef: React.RefObject<HTMLDivElement | null>;
  agentRef: React.RefObject<HTMLDivElement | null>;
}) {
  const { lang } = useI18n();
  const [showAllDnsbl, setShowAllDnsbl] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const activeRisks = report.riskScores.filter((r) => r.status !== 'no_key');
  const activeIsps = report.ispMatrix.filter((r) => r.status !== 'no_key');
  const hiddenKeys = [
    ...new Set([
      ...report.riskScores.filter((r) => r.status === 'no_key').map((r) => r.source),
      ...report.ispMatrix.filter((r) => r.status === 'no_key').map((r) => r.source),
    ]),
  ];

  const aiStability = useMemo(
    () =>
      evaluateAiStability({
        basic: report.basic,
        geoCompare: report.geoCompare,
        riskScores: report.riskScores,
        riskFlags: report.riskFlags,
        riskFlagEvidence: report.riskFlagEvidence,
        dnsbl: report.dnsbl,
        ipKind: report.verdict.ipKind,
        unlocks: report.unlocks,
        clientUnlocks: isSelfMode ? clientUnlocks : undefined,
        webrtcLeaked: isSelfMode ? Boolean(webrtc?.leaked) : false,
      }),
    [report, isSelfMode, clientUnlocks, webrtc?.leaked]
  );

  const unlocksToShow = report.unlocks.length > 0 ? report.unlocks : (clientUnlocks ?? []);
  const isLatencyOnly = report.unlocks.length === 0 && (clientUnlocks?.length ?? 0) > 0;

  const baseUrl = cfg?.publicUrl || (typeof window !== 'undefined' ? window.location.origin : '');
  const agentCmd = `curl -sL "${baseUrl}/agent.sh" | bash`;

  const copyAgent = async () => {
    try {
      await navigator.clipboard.writeText(agentCmd);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1500);
    } catch {
      // ignore
    }
  };

  const regCountryText = countryName(
    report.basic.registrationCountryCode,
    lang,
    report.basic.registrationCountry
  );
  const usageCountryText = countryName(
    report.basic.usageCountryCode,
    lang,
    report.basic.usageCountry
  );

  return (
    <div ref={detailsRef} className="max-w-[1440px] mx-auto px-5 sm:px-8 py-12 space-y-12 bg-white">
      {/* Top 4-Column Summary Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-neutral-200 divide-y sm:divide-y-0 sm:divide-x divide-neutral-200">
        {/* 01 / AI Stability (Claude · Gemini · Codex) */}
        <div className="p-5 space-y-2.5">
          <div className="flex items-center justify-between text-[10px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            <span>{lang === 'zh' ? '01 / AI 稳定度评估' : '01 / AI STABILITY'}</span>
            <span
              className={`inline-block w-2 h-2 rounded-full ${
                aiStability.overall === 'blocked'
                  ? 'bg-rose-500'
                  : aiStability.overall === 'caution'
                    ? 'bg-amber-500'
                    : 'bg-emerald-500'
              }`}
            />
          </div>
          <div className="text-[13px] font-semibold text-neutral-900 leading-snug">
            {getAiOverallHeadline(aiStability.overall, lang)}
          </div>
          <div className="space-y-1.5 pt-0.5">
            {aiStability.services.map((svc) => {
              const dotCls =
                svc.status === 'blocked'
                  ? 'bg-rose-500'
                  : svc.status === 'caution'
                    ? 'bg-amber-500'
                    : 'bg-emerald-500';
              const badgeCls =
                svc.status === 'blocked'
                  ? 'bg-rose-50 text-rose-700 border-rose-200'
                  : svc.status === 'caution'
                    ? 'bg-amber-50 text-amber-700 border-amber-200'
                    : 'bg-emerald-50 text-emerald-700 border-emerald-200';
              return (
                <div
                  key={svc.id}
                  className="flex items-center justify-between gap-2 text-[11px] font-mono"
                >
                  <span className="inline-flex items-center gap-1.5 text-neutral-800 font-medium shrink-0">
                    <span className={`w-1.5 h-1.5 rounded-full ${dotCls}`} />
                    <span>{svc.name}</span>
                  </span>
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span className="text-[10px] text-neutral-500 truncate">
                      {getAiReasonLabel(svc.reasonCode, lang)}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 text-[9.5px] leading-none rounded-[2px] border shrink-0 ${badgeCls}`}
                    >
                      {getAiStatusLabel(svc.status, lang)}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* 02 / Routing & Origin */}
        <div className="p-5 space-y-1.5">
          <div className="text-[10px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            {lang === 'zh' ? '02 / 路由与原生属性' : '02 / ROUTING & ORIGIN'}
          </div>
          <div className="text-sm font-semibold text-neutral-900">
            {countryFlag(report.basic.registrationCountryCode)} {regCountryText} →{' '}
            {countryFlag(report.basic.usageCountryCode)} {usageCountryText}
          </div>
          <div className="text-[11px] font-mono text-neutral-500">
            {report.basic.nativeLabel === 'native'
              ? lang === 'zh'
                ? '原生 IP'
                : 'NATIVE IP'
              : report.basic.nativeLabel === 'broadcast'
                ? lang === 'zh'
                  ? '广播 IP'
                  : 'BROADCAST IP'
                : lang === 'zh'
                  ? '归属未知'
                  : 'ORIGIN UNKNOWN'}{' '}
            ·{' '}
            {report.verdict.locationConsistent
              ? lang === 'zh'
                ? '多源定位一致'
                : 'GEO CONSISTENT'
              : lang === 'zh'
                ? '存在定位漂移'
                : 'GEO DRIFT'}
          </div>
        </div>

        {/* 03 / Privacy & Leaks */}
        <div className="p-5 space-y-1.5">
          <div className="text-[10px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            {lang === 'zh' ? '03 / 隐私与泄露体检' : '03 / PRIVACY & LEAKS'}
          </div>
          <div className="text-sm font-semibold text-neutral-900">
            {webrtc?.leaked
              ? lang === 'zh'
                ? '检测到 WebRTC IP 泄露'
                : 'WebRTC IP Leak Detected'
              : report.requestMeta?.hasProxyHeaderLeak
                ? lang === 'zh'
                  ? '检测到代理请求头暴露'
                  : 'Proxy Header Exposed'
                : lang === 'zh'
                  ? '未发现浏览器泄露'
                  : 'No Browser Leak Detected'}
          </div>
          <div className="text-[11px] font-mono text-neutral-500">
            {lang === 'zh'
              ? `时区：${consistency?.timezoneMatch === false ? '不一致' : '正常'} · 自动化：${fingerprint?.webdriver ? '是' : '否'}`
              : `TZ: ${consistency?.timezoneMatch === false ? 'MISMATCH' : 'OK'} · WEBDRIVER: ${fingerprint?.webdriver ? 'TRUE' : 'FALSE'}`}
          </div>
        </div>

        {/* 04 / DNSBL Blacklists */}
        <div className="p-5 space-y-1.5">
          <div className="text-[10px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            {lang === 'zh' ? '04 / DNSBL 黑名单' : '04 / DNSBL BLACKLISTS'}
          </div>
          <div className="text-sm font-semibold text-neutral-900">
            {report.dnsbl.listedCount === 0
              ? lang === 'zh'
                ? `干净（已校验 ${report.dnsbl.checked} 组）`
                : `Clean (${report.dnsbl.checked} Lists Checked)`
              : lang === 'zh'
                ? `命中 ${report.dnsbl.listedCount} / ${report.dnsbl.checked} 组`
                : `${report.dnsbl.listedCount} / ${report.dnsbl.checked} Listed`}
          </div>
          <div className="text-[11px] font-mono text-neutral-500 truncate">
            {report.basic.rdns ??
              report.basic.cidr ??
              (lang === 'zh' ? '实时 UDP RBL 直连扫描' : 'Direct UDP RBL Check')}
          </div>
        </div>
      </section>

      {/* Section A: Threat Scores, Active ISP Matrix & AI/Dev Services */}
      <section className="grid grid-cols-1 lg:grid-cols-12 gap-8">
        {/* Left 7 cols: Active Threat & ISP Breakdown */}
        <div className="lg:col-span-7 space-y-4">
          <div className="flex items-baseline justify-between border-b border-neutral-900 pb-2">
            <h2 className="text-xs font-mono font-semibold tracking-[0.08em] uppercase text-neutral-900">
              {lang === 'zh'
                ? '多源威胁情报与网络分类'
                : 'THREAT INTELLIGENCE & NETWORK CLASSIFICATION'}
            </h2>
            <span className="text-[11px] font-mono text-neutral-400">
              {lang === 'zh'
                ? `${activeRisks.length} 个活跃风控源`
                : `${activeRisks.length} ACTIVE SOURCES`}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 border border-neutral-200 divide-y sm:divide-y-0 sm:divide-x divide-neutral-200">
            {/* Active Risk Scores */}
            <div className="divide-y divide-neutral-100">
              <div className="px-4 py-2 bg-neutral-50 text-[10px] font-mono uppercase tracking-wider text-neutral-500">
                {lang === 'zh' ? '风险评分（0–100）' : 'RISK SCORES (0–100)'}
              </div>
              {activeRisks.map((row) => (
                <div key={row.source} className="flex items-center justify-between px-4 py-2.5 text-xs">
                  <span className="font-mono text-neutral-700">{row.source}</span>
                  <div className="flex items-center gap-3">
                    <span className="font-mono font-semibold text-neutral-900">
                      {row.displayValue}
                    </span>
                    <span
                      className={`px-1.5 py-0.5 text-[10px] font-mono rounded-[2px] border ${
                        row.status === 'error' || row.status === 'skipped'
                          ? 'bg-neutral-50 text-neutral-400 border-neutral-200'
                          : row.level === 'high' || row.level === 'critical'
                            ? 'bg-rose-50 text-rose-700 border-rose-200'
                            : row.level === 'medium'
                              ? 'bg-amber-50 text-amber-700 border-amber-200'
                              : 'bg-emerald-50 text-emerald-700 border-emerald-200'
                      }`}
                    >
                      {row.status === 'error'
                        ? lang === 'zh'
                          ? '超时'
                          : 'TIMEOUT'
                        : row.status === 'skipped'
                          ? lang === 'zh'
                            ? '套餐不含'
                            : 'PLAN N/A'
                          : getRiskLevelLabel(row.level, lang)}
                    </span>
                  </div>
                </div>
              ))}
            </div>

            {/* Active ISP Classification */}
            <div className="divide-y divide-neutral-100">
              <div className="px-4 py-2 bg-neutral-50 text-[10px] font-mono uppercase tracking-wider text-neutral-500 flex justify-between">
                <span>{lang === 'zh' ? 'ISP 类型' : 'ISP TYPE'}</span>
                <span>{lang === 'zh' ? '使用 / 公司' : 'USAGE / COMPANY'}</span>
              </div>
              {activeIsps.map((row) => (
                <div key={row.source} className="flex items-center justify-between px-4 py-2.5 text-xs">
                  <span className="font-mono text-neutral-700">{row.source}</span>
                  <div className="flex items-center gap-1.5 font-mono text-[11px]">
                    {row.status === 'skipped' ? (
                      <span className="px-1.5 py-0.5 rounded-[2px] bg-neutral-50 text-neutral-400 border border-neutral-200 text-[10px]">
                        {lang === 'zh' ? '免费版不含' : 'FREE / N/A'}
                      </span>
                    ) : (
                      <>
                        <span className="px-1.5 py-0.5 rounded-[2px] bg-neutral-100 text-neutral-800 border border-neutral-200">
                          {getIspCategoryLabel(row.usageType, lang)}
                        </span>
                        <span className="px-1.5 py-0.5 rounded-[2px] bg-white text-neutral-500 border border-neutral-200">
                          {getIspCategoryLabel(row.companyType, lang)}
                        </span>
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Expandable DNSBL strip */}
          <div className="border border-neutral-200 px-4 py-3 space-y-2.5">
            <div className="flex items-center justify-between text-xs">
              <span className="font-mono text-neutral-700">
                {lang === 'zh'
                  ? `实时 UDP DNSBL 黑名单（命中 ${report.dnsbl.listedCount}/${report.dnsbl.checked}）`
                  : `REALTIME UDP DNSBL (${report.dnsbl.listedCount}/${report.dnsbl.checked} HIT)`}
              </span>
              {report.dnsbl.entries.length > 0 && (
                <button
                  type="button"
                  onClick={() => setShowAllDnsbl((v) => !v)}
                  className="inline-flex items-center gap-1 text-[11px] font-mono text-blue-600 hover:underline"
                >
                  <span>
                    {showAllDnsbl
                      ? lang === 'zh'
                        ? '收起'
                        : 'COLLAPSE'
                      : lang === 'zh'
                        ? `展开全部 ${report.dnsbl.entries.length} 组`
                        : `SHOW ALL ${report.dnsbl.entries.length}`}
                  </span>
                  {showAllDnsbl ? (
                    <ChevronUp className="w-3 h-3" />
                  ) : (
                    <ChevronDown className="w-3 h-3" />
                  )}
                </button>
              )}
            </div>
            {(showAllDnsbl || report.dnsbl.listedCount > 0) && (
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-1.5 pt-1">
                {(showAllDnsbl
                  ? report.dnsbl.entries
                  : report.dnsbl.entries.filter((e) => e.listed)
                ).map((entry) => {
                  const isSkippedOrErr = entry.status === 'skipped' || entry.status === 'error';
                  return (
                    <div
                      key={entry.zone}
                      className={`px-2.5 py-1.5 text-[11px] font-mono border rounded-[2px] flex items-center justify-between ${
                        entry.listed
                          ? 'bg-rose-50 border-rose-200 text-rose-700'
                          : isSkippedOrErr
                            ? 'bg-neutral-50 border-neutral-200 text-neutral-400'
                            : 'bg-neutral-50 border-neutral-200 text-neutral-600'
                      }`}
                    >
                      <span className="truncate">{entry.name}</span>
                      <span>
                        {entry.listed
                          ? lang === 'zh'
                            ? '命中'
                            : 'HIT'
                          : entry.status === 'skipped'
                            ? lang === 'zh'
                              ? '跳过'
                              : 'SKIP'
                            : entry.status === 'error'
                              ? lang === 'zh'
                                ? '失败'
                                : 'ERR'
                              : lang === 'zh'
                                ? '正常'
                                : 'OK'}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          {hiddenKeys.length > 0 && (
            <p className="text-[11px] font-mono text-neutral-400">
              {lang === 'zh' ? (
                <>
                  + 已隐藏 {hiddenKeys.length} 个未配置 Key 的可选数据源（{hiddenKeys.join('、')}
                  ）。在 <span className="text-neutral-600">.env</span> 填入后自动热启用。
                </>
              ) : (
                <>
                  + {hiddenKeys.length} optional commercial providers hidden ({hiddenKeys.join(', ')}
                  ). Add keys in <span className="text-neutral-600">.env</span> to hot-enable.
                </>
              )}
            </p>
          )}
        </div>

        {/* Right 5 cols: AI & Dev Services + Privacy Audit */}
        <div className="lg:col-span-5 space-y-6">
          <div className="space-y-3">
            <div className="flex items-baseline justify-between border-b border-neutral-900 pb-2">
              <h2 className="text-xs font-mono font-semibold tracking-[0.08em] uppercase text-neutral-900">
                {lang === 'zh' ? 'AI 与常用服务解锁 / 连通性' : 'AI & DEVELOPER SERVICES'}
              </h2>
              <span className="text-[10px] font-mono text-neutral-400 uppercase">
                {isLatencyOnly
                  ? lang === 'zh'
                    ? '本机延迟实测'
                    : 'CLIENT LATENCY'
                  : report.unlocks.length > 0
                    ? lang === 'zh'
                      ? '探针精准实测'
                      : 'AGENT VERIFIED'
                    : lang === 'zh'
                      ? '需运行 VPS 探针'
                      : 'VPS AGENT NEEDED'}
              </span>
            </div>

            {loadingClientUnlocks && unlocksToShow.length === 0 ? (
              <div className="text-xs font-mono text-neutral-400 py-3">
                {lang === 'zh' ? '正在探测服务连通性...' : 'Probing endpoints...'}
              </div>
            ) : unlocksToShow.length === 0 ? (
              <div className="border border-dashed border-neutral-300 p-4 text-xs text-neutral-500">
                {lang === 'zh'
                  ? '指定 IP 查询不含目标节点解锁实测；在目标 VPS 运行下方一行探针即可获取 9 大平台精准解锁地区。'
                  : 'Remote IP lookup cannot test target-side unlocks directly. Run the one-line VPS agent below on the target host for verified unlock regions.'}
              </div>
            ) : (
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {unlocksToShow.map((item) => {
                  const blocked = item.status === 'blocked' || item.status === 'unreachable';
                  return (
                    <div
                      key={item.id}
                      className={`border rounded-[2px] px-3 py-2 flex items-center justify-between gap-2 text-xs ${
                        blocked
                          ? 'bg-rose-50/60 border-rose-200 text-rose-700'
                          : 'bg-white border-neutral-200 text-neutral-800'
                      }`}
                    >
                      <span className="inline-flex items-center gap-1.5 min-w-0">
                        <ServiceLogo id={item.id} blocked={blocked} />
                        <span className="font-medium truncate">{item.name}</span>
                      </span>
                      <span className="font-mono text-[10px] shrink-0 text-neutral-500">
                        {formatServiceUnlockDetail(item, lang)}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}
          </div>

          <div className="space-y-3">
            <div className="flex items-baseline justify-between border-b border-neutral-900 pb-2">
              <h2 className="text-xs font-mono font-semibold tracking-[0.08em] uppercase text-neutral-900">
                {lang === 'zh' ? '浏览器隐私与泄露体检' : 'BROWSER PRIVACY & LEAK AUDIT'}
              </h2>
            </div>
            <div className="border border-neutral-200 divide-y divide-neutral-100 text-xs">
              <div className="flex justify-between gap-4 px-4 py-2.5">
                <span className="text-neutral-500 shrink-0">
                  {lang === 'zh' ? 'WebRTC 公网候选' : 'WebRTC Public Candidate'}
                </span>
                <span
                  className={`font-mono text-right truncate ${
                    webrtc?.leaked ? 'text-rose-600 font-semibold' : 'text-neutral-900'
                  }`}
                >
                  {webrtc?.publicIps.length
                    ? webrtc.publicIps.join(', ')
                    : lang === 'zh'
                      ? '无（安全）'
                      : 'None (Safe)'}
                </span>
              </div>
              <div className="flex justify-between gap-4 px-4 py-2.5">
                <span className="text-neutral-500 shrink-0">
                  {lang === 'zh' ? '系统时区 / 语言' : 'System Timezone / Lang'}
                </span>
                <span className="font-mono text-neutral-900 text-right truncate">
                  {consistency?.browserTimezone ?? '-'} · {consistency?.browserLang ?? '-'}
                </span>
              </div>
              <div className="flex justify-between gap-4 px-4 py-2.5">
                <span className="text-neutral-500 shrink-0">
                  {lang === 'zh' ? '自建 UDP:53 DNS 泄露' : 'Self-Hosted UDP:53 DNS Leak'}
                </span>
                <span className="font-mono text-neutral-600 text-right truncate">
                  {dnsLeak?.enabled
                    ? dnsLeak.resolvers.map((r) => r.resolverIp).join(', ') ||
                      (lang === 'zh' ? '未捕获' : 'No hits')
                    : lang === 'zh'
                      ? '未开启 (.env)'
                      : 'Disabled (.env)'}
                </span>
              </div>
              <div className="flex justify-between gap-4 px-4 py-2.5">
                <span className="text-neutral-500 shrink-0">
                  {lang === 'zh' ? '浏览器指纹 / 自动化' : 'Browser Fingerprint / WebDriver'}
                </span>
                <span className="font-mono text-neutral-700 text-right">
                  {fingerprint?.compositeHash ?? '-'} ·{' '}
                  {fingerprint?.webdriver
                    ? lang === 'zh'
                      ? '自动化'
                      : 'BOT'
                    : lang === 'zh'
                      ? '正常'
                      : 'HUMAN'}
                </span>
              </div>
              {routes && routes.filter((r) => r.status === 'ok').length > 0 && (
                <div className="flex justify-between gap-4 px-4 py-2.5">
                  <span className="text-neutral-500 shrink-0">
                    {lang === 'zh' ? '出口回显检测' : 'Echo Exit Check'}
                  </span>
                  <span className="font-mono text-neutral-700 text-right truncate">
                    {routes
                      .filter((r) => r.status === 'ok')
                      .map((r) => `${r.ip} (${r.latencyMs}ms)`)
                      .join(' · ')}
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      </section>

      {/* Section B: Multi-Source Geo Drift Table + VPS One-Line Probe */}
      <section ref={agentRef} className="grid grid-cols-1 lg:grid-cols-12 gap-8 pt-2">
        <div className="lg:col-span-6 space-y-3">
          <div className="flex items-baseline justify-between border-b border-neutral-900 pb-2">
            <h2 className="text-xs font-mono font-semibold tracking-[0.08em] uppercase text-neutral-900">
              {lang === 'zh' ? '多源地理位置交叉比对' : 'MULTI-SOURCE GEO CONSISTENCY'}
            </h2>
            <span className="text-[10px] font-mono text-neutral-400">
              {lang === 'zh'
                ? `${report.geoCompare.length} 个地理库`
                : `${report.geoCompare.length} DATABASES`}
            </span>
          </div>
          <div className="border border-neutral-200 overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-neutral-50 border-b border-neutral-200 font-mono text-[10px] uppercase text-neutral-500">
                <tr>
                  <th className="px-3.5 py-2 font-medium">
                    {lang === 'zh' ? '数据源' : 'Source'}
                  </th>
                  <th className="px-3.5 py-2 font-medium">
                    {lang === 'zh' ? '国家 / 地区' : 'Country'}
                  </th>
                  <th className="px-3.5 py-2 font-medium">
                    {lang === 'zh' ? '省市' : 'City'}
                  </th>
                  <th className="px-3.5 py-2 font-medium text-right">
                    {lang === 'zh' ? '耗时' : 'RTT'}
                  </th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-100">
                {report.geoCompare.map((g) => (
                  <tr key={g.source}>
                    <td className="px-3.5 py-2 font-mono font-medium text-neutral-800">
                      {formatGeoSourceName(g.source, lang)}
                    </td>
                    <td className="px-3.5 py-2 text-neutral-700">
                      {g.status === 'ok' ? (
                        `${countryFlag(g.countryCode)} ${countryName(g.countryCode, lang, g.country ?? '-')} (${g.countryCode ?? '-'})`
                      ) : (
                        <span className="text-neutral-400 font-mono">
                          {lang === 'zh' ? '超时' : 'TIMEOUT'}
                        </span>
                      )}
                    </td>
                    <td className="px-3.5 py-2 text-neutral-600">
                      {[g.region, g.city].filter(Boolean).join(', ') || '-'}
                    </td>
                    <td className="px-3.5 py-2 text-right font-mono text-neutral-400">
                      {g.latencyMs !== null ? `${g.latencyMs}ms` : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="lg:col-span-6 space-y-3">
          <div className="flex items-baseline justify-between border-b border-neutral-900 pb-2">
            <h2 className="text-xs font-mono font-semibold tracking-[0.08em] uppercase text-neutral-900">
              {lang === 'zh' ? 'VPS 主动解锁探针与报告归档' : 'VPS ACTIVE UNLOCK AGENT & ARCHIVE'}
            </h2>
            <span className="text-[10px] font-mono text-neutral-400">
              {lang === 'zh' ? '25 端口 + 9 大平台' : 'PORT 25 + 9 SERVICES'}
            </span>
          </div>

          <div className="border border-neutral-200 p-4 space-y-3 bg-neutral-50/50">
            <p className="text-xs text-neutral-600 leading-relaxed">
              {lang === 'zh'
                ? '在目标 VPS 终端运行下方脚本，实测 ChatGPT / Claude / Gemini / Netflix / YouTube 精准解锁与 25 端口连通性，自动生成永久分享链接：'
                : 'Run the command below on your target VPS to probe real unlock regions for ChatGPT / Claude / Gemini / Netflix / YouTube plus SMTP port 25, and archive a permanent share link:'}
            </p>
            <div className="flex items-center gap-2 bg-white border border-neutral-300 rounded-[2px] px-3 py-2">
              <code className="flex-1 text-xs font-mono text-neutral-900 overflow-x-auto whitespace-nowrap">
                {agentCmd}
              </code>
              <button
                type="button"
                onClick={copyAgent}
                className="shrink-0 inline-flex items-center gap-1 px-2.5 py-1 bg-neutral-900 hover:bg-blue-600 text-white font-mono text-[10px] uppercase tracking-wider rounded-[2px] transition"
              >
                {copiedCmd ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                <span>
                  {copiedCmd
                    ? lang === 'zh'
                      ? '已复制'
                      : 'COPIED'
                    : lang === 'zh'
                      ? '复制'
                      : 'COPY'}
                </span>
              </button>
            </div>

            {report.mail && report.mail.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {report.mail.map((m) => (
                  <span
                    key={m.provider}
                    className={`px-2 py-0.5 text-[10px] font-mono border rounded-[2px] ${
                      m.port25Open
                        ? 'bg-emerald-50 border-emerald-200 text-emerald-700'
                        : 'bg-rose-50 border-rose-200 text-rose-700'
                    }`}
                  >
                    {m.provider}:25{' '}
                    {m.port25Open
                      ? lang === 'zh'
                        ? '开放'
                        : 'OPEN'
                      : lang === 'zh'
                        ? '屏蔽'
                        : 'BLOCKED'}
                  </span>
                ))}
              </div>
            )}

            {recentReports.length > 0 && (
              <div className="border-t border-neutral-200 pt-2.5 space-y-1">
                <div className="text-[10px] font-mono uppercase text-neutral-400 mb-1">
                  {lang === 'zh' ? '最近归档报告' : 'RECENT ARCHIVED REPORTS'}
                </div>
                {recentReports.slice(0, 5).map((item) => (
                  <Link
                    key={item.id}
                    to="/r/$id"
                    params={{ id: item.id }}
                    className="flex items-center justify-between text-xs py-1 hover:text-blue-600 transition"
                  >
                    <span className="font-mono">
                      {item.ip} {item.label ? `· ${item.label}` : ''}
                    </span>
                    <span className="font-mono text-[11px] text-neutral-400">
                      {item.usageCountry} →
                    </span>
                  </Link>
                ))}
              </div>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
