import { useState } from 'react';
import {
  Building2,
  Check,
  Copy,
  Download,
  Globe,
  LockOpen,
  ShieldCheck,
} from 'lucide-react';
import {
  countryFlag,
  ISP_CATEGORY_LABEL,
  RISK_LEVEL_LABEL,
  type IspCategory,
  type ProbeReport,
  type RiskLevel,
  type ServiceUnlockItem,
} from '@ip-lens/shared';
import { ServiceLogo } from './ServiceLogos';

function ispPillClass(cat: IspCategory): string {
  switch (cat) {
    case 'residential':
      return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/20';
    case 'mobile':
      return 'bg-teal-500/15 text-teal-300 border-teal-500/20';
    case 'business':
      return 'bg-zinc-500/20 text-zinc-300 border-zinc-500/25';
    case 'education':
      return 'bg-sky-500/15 text-sky-300 border-sky-500/20';
    case 'hosting':
      return 'bg-amber-500/15 text-amber-400 border-amber-500/20';
    case 'government':
      return 'bg-indigo-500/15 text-indigo-300 border-indigo-500/20';
    default:
      return 'bg-zinc-800/80 text-zinc-500 border-zinc-700/40';
  }
}

function riskBadgeClass(level: RiskLevel): string {
  switch (level) {
    case 'very_low':
      return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/20';
    case 'low':
      return 'bg-emerald-500/15 text-emerald-400 border-emerald-500/20';
    case 'medium':
      return 'bg-amber-500/15 text-amber-400 border-amber-500/20';
    case 'high':
      return 'bg-orange-500/15 text-orange-400 border-orange-500/25';
    case 'critical':
      return 'bg-rose-500/15 text-rose-400 border-rose-500/25';
    default:
      return 'bg-zinc-800/80 text-zinc-500 border-zinc-700/40';
  }
}

function riskDotColor(level: RiskLevel): string {
  switch (level) {
    case 'very_low':
    case 'low':
      return 'bg-emerald-400 shadow-[0_0_8px_rgba(52,211,153,0.75)]';
    case 'medium':
      return 'bg-amber-400 shadow-[0_0_8px_rgba(251,191,36,0.7)]';
    case 'high':
      return 'bg-orange-400 shadow-[0_0_8px_rgba(251,146,60,0.7)]';
    case 'critical':
      return 'bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.8)]';
    default:
      return 'bg-zinc-600';
  }
}

function unlockPillStyle(item: ServiceUnlockItem): {
  wrapper: string;
  label: string;
  labelCls: string;
  blocked: boolean;
} {
  switch (item.status) {
    case 'unlocked':
      return {
        wrapper: 'bg-[#171a20] border-white/10 hover:border-emerald-500/35',
        label: item.detail ?? (item.region ? `解锁 · ${item.region}` : '解锁'),
        labelCls: 'text-emerald-400',
        blocked: false,
      };
    case 'originals_only':
      return {
        wrapper: 'bg-[#171a20] border-amber-500/20',
        label: item.detail ?? '仅自制剧',
        labelCls: 'text-amber-400',
        blocked: false,
      };
    case 'reachable':
      return {
        wrapper: 'bg-[#171a20] border-white/10',
        label: item.detail ?? (item.latencyMs ? `连通 · ${item.latencyMs}ms` : '连通'),
        labelCls: 'text-sky-400',
        blocked: false,
      };
    case 'blocked':
      return {
        wrapper: 'bg-[#14161b] border-white/6 opacity-75',
        label: item.detail ?? '屏蔽',
        labelCls: 'text-rose-400/90 bg-rose-500/12 px-1.5 py-0.5 rounded text-[11px]',
        blocked: true,
      };
    case 'unreachable':
      return {
        wrapper: 'bg-[#14161b] border-white/6 opacity-70',
        label: '超时/不可达',
        labelCls: 'text-zinc-400',
        blocked: true,
      };
    default:
      return {
        wrapper: 'bg-[#14161b] border-white/6 opacity-70',
        label: '待探测',
        labelCls: 'text-zinc-500',
        blocked: false,
      };
  }
}

export function IpQualityCard({
  report,
  clientUnlocks,
  loadingClientUnlocks,
}: {
  report: ProbeReport;
  clientUnlocks?: ServiceUnlockItem[];
  loadingClientUnlocks?: boolean;
}) {
  const [copiedIp, setCopiedIp] = useState(false);

  const unlocksToShow = report.unlocks.length > 0 ? report.unlocks : (clientUnlocks ?? []);
  const isClientLatencyMode = report.unlocks.length === 0 && (clientUnlocks?.length ?? 0) > 0;

  const copyIp = async () => {
    try {
      await navigator.clipboard.writeText(report.basic.ip);
      setCopiedIp(true);
      setTimeout(() => setCopiedIp(false), 1600);
    } catch {
      // ignore
    }
  };

  const exportJson = () => {
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `ip-lens-${report.basic.ip}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const cityDisplay = [report.basic.region, report.basic.city].filter(Boolean).join(', ') || '-';

  return (
    <div className="card-surface p-5 sm:p-6 space-y-5">
      {/* Header Row */}
      <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-white/8">
        <div className="flex items-center gap-3">
          <h2 className="text-lg font-semibold tracking-tight text-zinc-100">IP 质量</h2>
          <button
            type="button"
            onClick={copyIp}
            className="inline-flex items-center gap-1.5 rounded-lg bg-white/5 hover:bg-white/10 border border-white/8 px-2.5 py-1 text-xs font-mono text-zinc-200 transition"
            title="点击复制 IP"
          >
            <span>{report.basic.ip}</span>
            {copiedIp ? (
              <Check className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Copy className="w-3.5 h-3.5 text-zinc-400" />
            )}
          </button>
          <span className="text-[11px] px-2 py-0.5 rounded bg-zinc-800/80 text-zinc-400 border border-white/6">
            IPv{report.basic.version}
          </span>
          {report.label && (
            <span className="text-xs px-2 py-0.5 rounded bg-sky-500/12 text-sky-300 border border-sky-500/20">
              {report.label}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2 text-xs text-zinc-400">
          {report.cached && (
            <span className="px-2 py-0.5 rounded bg-zinc-800 text-zinc-400 border border-white/6">
              缓存命中
            </span>
          )}
          <span className="tabular-nums">{report.durationMs}ms</span>
          <button
            type="button"
            onClick={exportJson}
            className="inline-flex items-center gap-1 rounded-lg bg-white/5 hover:bg-white/10 border border-white/8 px-2.5 py-1 text-zinc-300 transition"
          >
            <Download className="w-3.5 h-3.5" />
            <span>导出 JSON</span>
          </button>
        </div>
      </div>

      {/* 1. 基础信息 */}
      <section className="subcard-surface overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-white/6">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <Globe className="w-4 h-4 text-zinc-400" />
            <span>基础信息</span>
          </div>
          {report.basic.nativeLabel === 'native' && (
            <span className="px-2.5 py-0.5 rounded-md text-xs font-medium bg-emerald-500/15 text-emerald-400 border border-emerald-500/25">
              原生 IP
            </span>
          )}
          {report.basic.nativeLabel === 'broadcast' && (
            <span className="px-2.5 py-0.5 rounded-md text-xs font-medium bg-amber-500/15 text-amber-400 border border-amber-500/25">
              广播 IP
            </span>
          )}
          {report.basic.nativeLabel === 'unknown' && (
            <span className="px-2.5 py-0.5 rounded-md text-xs font-medium bg-zinc-800 text-zinc-400 border border-white/8">
              原生状态未知
            </span>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x divide-white/6 border-b border-white/6">
          <div className="px-4 py-3">
            <div className="text-xs text-zinc-400 mb-1">AS 编号</div>
            <div className="text-sm font-mono font-medium text-zinc-100">
              {report.basic.asn ?? '-'}
            </div>
          </div>
          <div className="px-4 py-3">
            <div className="text-xs text-zinc-400 mb-1">AS 组织</div>
            <div className="text-sm font-medium text-zinc-100 truncate" title={report.basic.asOrg ?? '-'}>
              {report.basic.asOrg ?? '-'}
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x divide-white/6 border-b border-white/6">
          <div className="px-4 py-3">
            <div className="text-xs text-zinc-400 mb-1">注册地</div>
            <div className="text-sm font-medium text-zinc-100 flex items-center gap-1.5">
              <span>{countryFlag(report.basic.registrationCountryCode)}</span>
              <span>{report.basic.registrationCountry}</span>
              {report.basic.rir && (
                <span className="text-[11px] text-zinc-500 font-mono">({report.basic.rir})</span>
              )}
            </div>
          </div>
          <div className="px-4 py-3">
            <div className="text-xs text-zinc-400 mb-1">使用地</div>
            <div className="text-sm font-medium text-zinc-100 flex items-center gap-1.5">
              <span>{countryFlag(report.basic.usageCountryCode)}</span>
              <span>{report.basic.usageCountry}</span>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 divide-y sm:divide-y-0 sm:divide-x divide-white/6">
          <div className="px-4 py-3">
            <div className="text-xs text-zinc-400 mb-1">城市</div>
            <div className="text-sm font-medium text-zinc-100">{cityDisplay}</div>
          </div>
          <div className="px-4 py-3">
            <div className="text-xs text-zinc-400 mb-1">网段 / rDNS</div>
            <div className="text-xs font-mono text-zinc-300 truncate" title={report.basic.rdns ?? report.basic.cidr ?? '-'}>
              {report.basic.cidr ?? '-'}
              {report.basic.rdns ? ` · ${report.basic.rdns}` : ''}
            </div>
          </div>
        </div>
      </section>

      {/* 2. ISP 类型 (使用 / 公司 双列矩阵) */}
      <section className="subcard-surface overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-white/6">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <Building2 className="w-4 h-4 text-zinc-400" />
            <span>ISP 类型</span>
          </div>
          <span className="text-xs text-zinc-500">使用 / 公司</span>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2">
          {report.ispMatrix.map((row, idx) => (
            <div
              key={row.source}
              className={`flex items-center justify-between px-4 py-2.5 border-b border-white/6 ${
                idx % 2 === 0 ? 'sm:border-r sm:border-white/6' : ''
              }`}
            >
              <div className="flex items-center gap-2">
                <span className="text-sm text-zinc-300">{row.source}</span>
                {row.status === 'no_key' && (
                  <span className="text-[10px] px-1.5 py-0.2 rounded bg-zinc-800 text-zinc-500">
                    未配 Key
                  </span>
                )}
              </div>
              <div className="flex items-center gap-1.5">
                <span
                  className={`min-w-[40px] text-center px-2 py-0.5 rounded text-xs border ${ispPillClass(row.usageType)}`}
                  title={row.rawUsage ?? undefined}
                >
                  {ISP_CATEGORY_LABEL[row.usageType]}
                </span>
                <span
                  className={`min-w-[40px] text-center px-2 py-0.5 rounded text-xs border ${ispPillClass(row.companyType)}`}
                  title={row.rawCompany ?? undefined}
                >
                  {ISP_CATEGORY_LABEL[row.companyType]}
                </span>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* 3. 风险度 */}
      <section className="subcard-surface overflow-hidden">
        <div className="flex items-center justify-between px-4 py-3 border-b border-white/6">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <ShieldCheck className="w-4 h-4 text-zinc-400" />
            <span>风险度</span>
          </div>
          <span className="text-xs text-zinc-500">多源欺诈 / 滥用评分</span>
        </div>

        <div className="divide-y divide-white/6">
          {report.riskScores.map((row) => {
            const pct = row.score !== null ? Math.max(1.5, Math.min(98.5, row.score)) : null;
            return (
              <div key={row.source} className="flex items-center gap-4 px-4 py-3">
                <div className="w-28 shrink-0 flex items-center gap-1.5">
                  <span className="text-sm text-zinc-300">{row.source}</span>
                </div>

                <div className="flex-1 risk-track">
                  {pct !== null && (
                    <div
                      className={`risk-dot ${riskDotColor(row.level)}`}
                      style={{ left: `${pct}%` }}
                    />
                  )}
                </div>

                <div className="flex items-center justify-end gap-3 w-36 shrink-0">
                  <span className="text-xs font-mono text-zinc-400 min-w-[32px] text-right">
                    {row.displayValue}
                  </span>
                  <span
                    className={`min-w-[66px] text-center px-2 py-0.5 rounded text-xs border ${riskBadgeClass(row.level)}`}
                  >
                    {row.status === 'no_key' ? '未配 Key' : RISK_LEVEL_LABEL[row.level]}
                  </span>
                </div>
              </div>
            );
          })}
        </div>
      </section>

      {/* 4. 服务解锁 */}
      <section className="subcard-surface overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 border-b border-white/6">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <LockOpen className="w-4 h-4 text-zinc-400" />
            <span>服务解锁</span>
          </div>
          <span className="text-xs text-zinc-500">
            {isClientLatencyMode
              ? '浏览器连通性/延迟（精准地区解锁请用 VPS 探针上报）'
              : report.unlocks.length > 0
                ? '目标节点精准解锁实测'
                : '运行 VPS 一键探针即可获取 9 大平台精准解锁'}
          </span>
        </div>

        <div className="p-4">
          {loadingClientUnlocks && unlocksToShow.length === 0 ? (
            <div className="text-xs text-zinc-400 py-2">正在探测各大 AI 与流媒体节点连通性...</div>
          ) : unlocksToShow.length === 0 ? (
            <div className="text-xs text-zinc-500 py-2">
              当前为指定 IP 查询模式，未附带目标节点主动解锁数据。可切换至「VPS 一键探针」在目标机器上执行脚本上报。
            </div>
          ) : (
            <div className="flex flex-wrap gap-2.5">
              {unlocksToShow.map((item) => {
                const st = unlockPillStyle(item);
                return (
                  <div
                    key={item.id}
                    className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-full border text-xs transition ${st.wrapper}`}
                  >
                    <ServiceLogo id={item.id} blocked={st.blocked} />
                    <span className="font-medium text-zinc-200">{item.name}</span>
                    <span className={st.labelCls}>{st.label}</span>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </section>
    </div>
  );
}
