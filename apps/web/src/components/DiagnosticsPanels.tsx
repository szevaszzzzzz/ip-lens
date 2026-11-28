import { useState } from 'react';
import { Link } from '@tanstack/react-router';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Mail,
  Network,
  Radio,
  ShieldAlert,
  Terminal,
  XCircle,
} from 'lucide-react';
import {
  countryFlag,
  RISK_LEVEL_LABEL,
  type ProbeReport,
  type PublicConfig,
} from '@ip-lens/shared';
import type { RecentReportItem } from '../lib/api';
import type {
  BrowserFingerprintResult,
  ConsistencyCheckResult,
  DnsLeakProbeResult,
  RouteEchoResult,
  WebRtcLeakResult,
} from '../probes/browserProbes';

export function PurityBanner({ report }: { report: ProbeReport }) {
  const { purity, riskFlags, dnsbl } = report;
  const scoreColor =
    purity.purityScore >= 80
      ? 'text-emerald-400'
      : purity.purityScore >= 55
        ? 'text-amber-400'
        : 'text-rose-400';

  const flagEntries: Array<{ key: keyof typeof riskFlags; label: string }> = [
    { key: 'proxy', label: 'Proxy' },
    { key: 'vpn', label: 'VPN' },
    { key: 'tor', label: 'Tor' },
    { key: 'datacenter', label: '机房 IDC' },
    { key: 'relay', label: 'Relay' },
    { key: 'crawler', label: '爬虫' },
    { key: 'abuser', label: '滥用源' },
    { key: 'bogon', label: 'Bogon' },
  ];

  return (
    <div className="card-surface p-5 space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex items-center gap-4">
          <div className="flex flex-col items-center justify-center w-20 h-20 rounded-2xl bg-white/[0.03] border border-white/8">
            <span className={`text-2xl font-bold tabular-nums ${scoreColor}`}>
              {purity.purityScore}
            </span>
            <span className="text-[10px] text-zinc-500">纯净度 / 100</span>
          </div>
          <div>
            <div className="flex items-center gap-2">
              <span className="text-base font-semibold text-zinc-100">IPPure 风格综合评估</span>
              <span className="text-xs px-2 py-0.5 rounded bg-white/6 text-zinc-300">
                {RISK_LEVEL_LABEL[purity.level]}
              </span>
            </div>
            <p className="text-xs text-zinc-400 mt-1">
              综合风险系数 <strong className="text-zinc-200">{purity.riskIndex}%</strong> ·
              黑名单命中 <strong className="text-zinc-200">{dnsbl.listedCount}/{dnsbl.checked}</strong> ·
              {report.basic.nativeLabel === 'native'
                ? '原生本土归属'
                : report.basic.nativeLabel === 'broadcast'
                  ? '跨国广播 IP'
                  : '归属待确认'}
            </p>
            <div className="flex flex-wrap gap-3 mt-2 text-[11px] text-zinc-500">
              <span>多源均分: {purity.breakdown.apiRiskAvg}</span>
              <span>DNSBL 惩罚: {purity.breakdown.dnsblPenalty}</span>
              <span>类型权重: {purity.breakdown.typePenalty}</span>
              <span>广播权重: {purity.breakdown.broadcastPenalty}</span>
            </div>
          </div>
        </div>

        {/* Risk Flags Matrix */}
        <div className="flex flex-wrap gap-1.5 max-w-md">
          {flagEntries.map(({ key, label }) => {
            const val = riskFlags[key];
            const cls =
              val === true
                ? 'bg-rose-500/15 text-rose-400 border-rose-500/30'
                : val === false
                  ? 'bg-emerald-500/10 text-emerald-400/90 border-emerald-500/20'
                  : 'bg-zinc-800/70 text-zinc-500 border-white/6';
            return (
              <span key={key} className={`px-2 py-0.5 rounded text-[11px] border ${cls}`}>
                {label}: {val === true ? '是' : val === false ? '否' : '-'}
              </span>
            );
          })}
        </div>
      </div>
    </div>
  );
}

export function GeoAndDnsblPanel({ report }: { report: ProbeReport }) {
  return (
    <div className="space-y-5">
      {/* Multi-source GeoIP Comparison */}
      <div className="card-surface overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-white/8">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <Network className="w-4 h-4 text-zinc-400" />
            <span>多源归属地交叉对比（IPLark 定位漂移检测）</span>
          </div>
          <span className="text-xs text-zinc-500">{report.geoCompare.length} 个数据源</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="text-zinc-500 border-b border-white/6 bg-white/[0.02]">
              <tr>
                <th className="px-4 py-2.5 font-medium">数据源</th>
                <th className="px-4 py-2.5 font-medium">国家/地区</th>
                <th className="px-4 py-2.5 font-medium">州省 / 城市</th>
                <th className="px-4 py-2.5 font-medium">ASN / 组织</th>
                <th className="px-4 py-2.5 font-medium text-right">耗时</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/6">
              {report.geoCompare.map((g) => (
                <tr key={g.source} className="hover:bg-white/[0.02]">
                  <td className="px-4 py-2.5 font-medium text-zinc-200">{g.source}</td>
                  <td className="px-4 py-2.5 text-zinc-300">
                    {g.status === 'ok'
                      ? `${countryFlag(g.countryCode)} ${g.country ?? '-'} (${g.countryCode ?? '-'})`
                      : <span className="text-zinc-500">请求超时/降级</span>}
                  </td>
                  <td className="px-4 py-2.5 text-zinc-300">
                    {[g.region, g.city].filter(Boolean).join(', ') || '-'}
                  </td>
                  <td className="px-4 py-2.5 text-zinc-400 font-mono truncate max-w-[240px]">
                    {g.asn ? `${g.asn} ` : ''}
                    {g.org ?? '-'}
                  </td>
                  <td className="px-4 py-2.5 text-right font-mono text-zinc-500">
                    {g.latencyMs !== null ? `${g.latencyMs}ms` : '-'}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* DNSBL Real-time Blacklist Scanner */}
      <div className="card-surface overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-white/8">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <ShieldAlert className="w-4 h-4 text-zinc-400" />
            <span>DNSBL 实时黑名单扫描（后端 UDP 直查）</span>
          </div>
          <span
            className={`text-xs px-2.5 py-0.5 rounded border ${
              report.dnsbl.listedCount === 0
                ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/20'
                : 'bg-rose-500/15 text-rose-400 border-rose-500/25'
            }`}
          >
            命中 {report.dnsbl.listedCount} / {report.dnsbl.checked}
          </span>
        </div>

        <div className="p-4">
          {report.dnsbl.entries.length === 0 ? (
            <p className="text-xs text-zinc-500">当前 IPv6 地址跳过 IPv4 DNSBL 扫描。</p>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
              {report.dnsbl.entries.map((entry) => (
                <div
                  key={entry.zone}
                  className={`flex items-center justify-between px-3 py-2 rounded-lg border text-xs ${
                    entry.listed
                      ? 'bg-rose-500/12 border-rose-500/30 text-rose-300'
                      : 'bg-[#15181e] border-white/6 text-zinc-300'
                  }`}
                >
                  <span className="truncate">{entry.name}</span>
                  {entry.listed ? (
                    <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  ) : (
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-500/80 shrink-0" />
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

export function LeakAndRoutingPanel({
  report,
  webrtc,
  consistency,
  routes,
  dnsLeak,
}: {
  report: ProbeReport;
  webrtc?: WebRtcLeakResult;
  consistency?: ConsistencyCheckResult;
  routes?: RouteEchoResult[];
  dnsLeak?: DnsLeakProbeResult;
}) {
  return (
    <div className="space-y-5">
      {/* WebRTC + Environment Consistency */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="card-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
              <Radio className="w-4 h-4 text-zinc-400" />
              <span>WebRTC 泄露检测</span>
            </div>
            {webrtc && (
              <span
                className={`text-xs px-2 py-0.5 rounded border ${
                  webrtc.status === 'leaked'
                    ? 'bg-rose-500/15 text-rose-400 border-rose-500/30'
                    : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/20'
                }`}
              >
                {webrtc.status === 'leaked'
                  ? '存在泄露'
                  : webrtc.status === 'safe'
                    ? '未检测到公网泄露'
                    : '浏览器已禁用'}
              </span>
            )}
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-zinc-500">公网 Candidate</span>
              <span className="font-mono text-zinc-200">
                {webrtc?.publicIps.length ? webrtc.publicIps.join(', ') : '无暴露'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-zinc-500">内网 Candidate</span>
              <span className="font-mono text-zinc-300">
                {webrtc?.localIps.length ? webrtc.localIps.join(', ') : '无 / 已隐藏'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-zinc-500">mDNS 保护地址</span>
              <span className="font-mono text-zinc-400 truncate max-w-[200px]">
                {webrtc?.mdnsHosts.length ? webrtc.mdnsHosts[0] : '-'}
              </span>
            </div>
          </div>
        </div>

        <div className="card-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
              <AlertTriangle className="w-4 h-4 text-zinc-400" />
              <span>伪装一致性体检</span>
            </div>
            {consistency && (
              <span
                className={`text-xs px-2 py-0.5 rounded border ${
                  consistency.warnings.length === 0
                    ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/20'
                    : 'bg-amber-500/15 text-amber-400 border-amber-500/25'
                }`}
              >
                {consistency.warnings.length === 0
                  ? '环境一致'
                  : `${consistency.warnings.length} 项偏移警告`}
              </span>
            )}
          </div>
          <div className="space-y-2 text-xs">
            <div className="flex justify-between gap-2">
              <span className="text-zinc-500">IP 时区 / 系统时区</span>
              <span className="font-mono text-zinc-200">
                {consistency?.ipTimezone ?? '-'} / {consistency?.browserTimezone ?? '-'}
              </span>
            </div>
            <div className="flex justify-between gap-2">
              <span className="text-zinc-500">浏览器语言</span>
              <span className="font-mono text-zinc-200">{consistency?.browserLang ?? '-'}</span>
            </div>
            {consistency?.warnings.map((w) => (
              <div
                key={w}
                className="text-[11px] px-2.5 py-1.5 rounded bg-amber-500/10 text-amber-300 border border-amber-500/20"
              >
                {w}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Multi-Route Exit & Dual Stack */}
      <div className="card-surface p-5 space-y-3">
        <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
          <Activity className="w-4 h-4 text-zinc-400" />
          <span>双栈与多路分流出口对比</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-3 lg:grid-cols-5 gap-2.5">
          {(routes ?? []).map((r) => (
            <div key={r.label} className="subcard-surface p-3 space-y-1">
              <div className="text-[11px] text-zinc-500">{r.label}</div>
              <div className="text-xs font-mono text-zinc-200 truncate">
                {r.status === 'ok'
                  ? r.ip
                  : r.status === 'unconfigured'
                    ? '未配置独立域名'
                    : '不可达'}
              </div>
              {r.latencyMs !== null && (
                <div className="text-[11px] text-emerald-400 font-mono">{r.latencyMs} ms</div>
              )}
            </div>
          ))}
        </div>
      </div>

      {/* DNS Leak & HTTP Proxy Header / TLS JA4 */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="card-surface p-5 space-y-3">
          <div className="text-sm font-medium text-zinc-200">DNS 泄露检测（自建 UDP:53）</div>
          {!dnsLeak?.enabled ? (
            <p className="text-xs text-zinc-500 leading-relaxed">
              当前未开启同进程 UDP 权威 DNS。在 <code className="text-zinc-300">.env</code> 中设置{' '}
              <code className="text-zinc-300">DNS_LEAK_ENABLED=true</code> 与{' '}
              <code className="text-zinc-300">DNS_LEAK_DOMAIN=dns.yourdomain.com</code> 并配置 NS 记录后自动激活。
            </p>
          ) : dnsLeak.resolvers.length === 0 ? (
            <p className="text-xs text-zinc-400">已触发探测 Token ({dnsLeak.token})，未捕获到递归解析器。</p>
          ) : (
            <div className="space-y-2">
              {dnsLeak.resolvers.map((res) => (
                <div
                  key={res.resolverIp}
                  className="flex items-center justify-between text-xs subcard-surface px-3 py-2"
                >
                  <span className="font-mono text-zinc-200">{res.resolverIp}</span>
                  <span className="text-zinc-400">
                    {countryFlag(res.countryCode)} {res.country ?? '-'} {res.asn ?? ''}
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="card-surface p-5 space-y-3">
          <div className="flex items-center justify-between">
            <span className="text-sm font-medium text-zinc-200">HTTP 代理头 & TLS 指纹</span>
            <span
              className={`text-xs px-2 py-0.5 rounded border ${
                report.requestMeta?.hasProxyHeaderLeak
                  ? 'bg-rose-500/15 text-rose-400 border-rose-500/30'
                  : 'bg-emerald-500/15 text-emerald-400 border-emerald-500/20'
              }`}
            >
              {report.requestMeta?.hasProxyHeaderLeak ? '检测到代理头' : '无透明代理头泄露'}
            </span>
          </div>
          <div className="space-y-1.5 text-xs">
            <div className="flex justify-between">
              <span className="text-zinc-500">TLS JA4</span>
              <span className="font-mono text-zinc-300">
                {report.requestMeta?.ja4 ?? '需前置 Caddy/Nginx 透传'}
              </span>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-500">TLS JA3</span>
              <span className="font-mono text-zinc-300">{report.requestMeta?.ja3 ?? '-'}</span>
            </div>
            <div className="flex justify-between">
              <span className="text-zinc-500">Forwarded 链</span>
              <span className="font-mono text-zinc-300">
                {report.requestMeta?.forwardedChain.length
                  ? report.requestMeta.forwardedChain.join(' → ')
                  : '直连'}
              </span>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

export function FingerprintPanel({ fp }: { fp?: BrowserFingerprintResult }) {
  if (!fp) {
    return <div className="card-surface p-5 text-xs text-zinc-400">正在采集浏览器软硬件指纹...</div>;
  }

  const rows: Array<[string, string]> = [
    ['综合指纹 Hash', fp.compositeHash],
    ['Canvas 2D Hash', fp.canvasHash],
    ['AudioContext Hash', fp.audioHash],
    ['WebGL Vendor', fp.webglVendor],
    ['WebGL Renderer', fp.webglRenderer],
    ['系统时区', `${fp.timezone} (UTC${fp.utcOffsetMin >= 0 ? '+' : ''}${fp.utcOffsetMin / 60})`],
    ['浏览器语言列表', fp.languages.join(', ')],
    ['硬件并发 / 内存', `${fp.hardwareConcurrency ?? '-'} 核 / ${fp.deviceMemoryGb ?? '-'} GB`],
    ['屏幕与像素比', `${fp.screen} · ${fp.colorDepth}-bit · DPR ${fp.devicePixelRatio}`],
    ['自动化标记 (WebDriver)', fp.webdriver ? '⚠️ 检测到自动化特征' : '正常浏览器 (false)'],
  ];

  return (
    <div className="card-surface overflow-hidden">
      <div className="flex items-center justify-between px-5 py-3.5 border-b border-white/8">
        <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
          <Cpu className="w-4 h-4 text-zinc-400" />
          <span>浏览器软硬件数字指纹（IPLark 维度）</span>
        </div>
        <span className="font-mono text-xs text-emerald-400">ID: {fp.compositeHash}</span>
      </div>
      <div className="divide-y divide-white/6">
        {rows.map(([k, v]) => (
          <div key={k} className="flex flex-col sm:flex-row sm:items-center justify-between gap-1 px-5 py-3 text-xs">
            <span className="text-zinc-400">{k}</span>
            <span className="font-mono text-zinc-100 break-all sm:text-right">{v}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

export function AgentAndMailPanel({
  cfg,
  report,
  recentReports,
}: {
  cfg?: PublicConfig;
  report: ProbeReport;
  recentReports: RecentReportItem[];
}) {
  const [copied, setCopied] = useState(false);
  const baseUrl = cfg?.publicUrl || (typeof window !== 'undefined' ? window.location.origin : '');
  const cmd = `curl -sL "${baseUrl}/agent.sh" | bash`;

  const copyCmd = async () => {
    try {
      await navigator.clipboard.writeText(cmd);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore
    }
  };

  return (
    <div className="space-y-5">
      {/* One-line VPS Probe Script */}
      <div className="card-surface p-5 space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 text-sm font-medium text-zinc-200">
            <Terminal className="w-4 h-4 text-emerald-400" />
            <span>VPS 一键精准解锁探针（复刻 DigVPS / IPQuality）</span>
          </div>
          <span className="text-xs text-zinc-500">支持任意 Linux / macOS</span>
        </div>
        <p className="text-xs text-zinc-400 leading-relaxed">
          在目标 VPS 或代理节点终端运行以下命令，探针将从目标 IP 实测 ChatGPT、Claude、Gemini、Netflix、Disney+、PrimeVideo、Reddit、TikTok、YouTube 解锁地区及 TCP 25 邮局连通性，并自动上报生成永久可分享的网页卡片链接。
        </p>
        <div className="flex items-center gap-2 bg-[#0b0d10] border border-white/10 rounded-xl px-4 py-3">
          <code className="flex-1 text-xs font-mono text-emerald-300 overflow-x-auto whitespace-nowrap">
            {cmd}
          </code>
          <button
            type="button"
            onClick={copyCmd}
            className="shrink-0 inline-flex items-center gap-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-emerald-300 border border-emerald-500/30 px-3 py-1.5 text-xs transition"
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            <span>{copied ? '已复制' : '复制命令'}</span>
          </button>
        </div>
      </div>

      {/* Mail Port 25 Connectivity (if present in report) */}
      {report.mail && report.mail.length > 0 && (
        <div className="card-surface overflow-hidden">
          <div className="flex items-center gap-2 px-5 py-3.5 border-b border-white/8 text-sm font-medium text-zinc-200">
            <Mail className="w-4 h-4 text-zinc-400" />
            <span>TCP 25 端口与主流邮局连通性</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 p-4">
            {report.mail.map((m) => (
              <div key={m.provider} className="subcard-surface px-3.5 py-2.5 flex items-center justify-between text-xs">
                <div>
                  <div className="font-medium text-zinc-200">{m.provider}</div>
                  <div className="text-[11px] font-mono text-zinc-500 truncate max-w-[170px]">{m.host}</div>
                </div>
                <span
                  className={`px-2 py-0.5 rounded border ${
                    m.port25Open
                      ? 'bg-emerald-500/15 text-emerald-400 border-emerald-500/25'
                      : 'bg-rose-500/12 text-rose-400 border-rose-500/25'
                  }`}
                >
                  {m.port25Open ? '25 开放' : '25 屏蔽'}
                </span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Recent Persisted Reports */}
      <div className="card-surface overflow-hidden">
        <div className="flex items-center justify-between px-5 py-3.5 border-b border-white/8">
          <span className="text-sm font-medium text-zinc-200">最近上报的 VPS 质量报告</span>
          <span className="text-xs text-zinc-500">SQLite 持久化归档</span>
        </div>
        {recentReports.length === 0 ? (
          <div className="p-5 text-xs text-zinc-500">暂无 VPS 探针上报记录。运行上方一行脚本即可立即生成首份报告。</div>
        ) : (
          <div className="divide-y divide-white/6">
            {recentReports.map((item) => (
              <Link
                key={item.id}
                to="/r/$id"
                params={{ id: item.id }}
                className="flex items-center justify-between px-5 py-3 hover:bg-white/[0.03] transition text-xs"
              >
                <div className="flex items-center gap-3">
                  <span className="font-mono text-zinc-100">{item.ip}</span>
                  {item.label && (
                    <span className="px-2 py-0.5 rounded bg-white/6 text-zinc-300">{item.label}</span>
                  )}
                  <span className="text-zinc-400">{item.usageCountry}</span>
                  {item.asn && <span className="font-mono text-zinc-500">{item.asn}</span>}
                </div>
                <div className="flex items-center gap-3">
                  <span className="text-emerald-400 font-mono">纯净度 {item.purityScore}</span>
                  <span className="text-zinc-500">查看卡片 →</span>
                </div>
              </Link>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
