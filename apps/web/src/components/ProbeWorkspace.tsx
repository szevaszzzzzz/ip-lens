import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import {
  Activity,
  Cpu,
  Layers,
  Loader2,
  RefreshCw,
  Shield,
  Sparkles,
  Terminal,
} from 'lucide-react';
import type { ProbeReport } from '@ip-lens/shared';
import {
  fetchDemoReport,
  fetchPublicConfig,
  fetchRecentReports,
  subscribeProbeStream,
} from '../lib/api';
import {
  evaluateEnvironmentConsistency,
  probeBrowserFingerprint,
  probeClientServiceLatency,
  probeDnsLeak,
  probeMultiRouteExits,
  probeWebRtcLeak,
} from '../probes/browserProbes';
import {
  AgentAndMailPanel,
  FingerprintPanel,
  GeoAndDnsblPanel,
  LeakAndRoutingPanel,
  PurityBanner,
} from './DiagnosticsPanels';
import { IpQualityCard } from './IpQualityCard';

export type WorkspaceTab = 'overview' | 'compare' | 'leak' | 'fingerprint' | 'agent';

const TABS: Array<{ id: WorkspaceTab; label: string; icon: typeof Shield }> = [
  { id: 'overview', label: 'IP 质量卡片', icon: Shield },
  { id: 'compare', label: '多源对比 & 黑名单', icon: Layers },
  { id: 'leak', label: '泄露与出口', icon: Activity },
  { id: 'fingerprint', label: '浏览器指纹', icon: Cpu },
  { id: 'agent', label: 'VPS 一键探针', icon: Terminal },
];

export function ProbeWorkspace({
  mode,
  targetIp,
  savedReport,
  activeTab,
  onTabChange,
}: {
  mode: 'self' | 'ip' | 'saved';
  targetIp?: string;
  savedReport?: ProbeReport;
  activeTab: WorkspaceTab;
  onTabChange: (tab: WorkspaceTab) => void;
}) {
  const navigate = useNavigate();
  const [streamReport, setStreamReport] = useState<ProbeReport | null>(null);
  const [streamStage, setStreamStage] = useState<string>('');
  const [streamError, setStreamError] = useState<{ code?: string; message: string } | null>(null);
  const [streamLoading, setStreamLoading] = useState(mode !== 'saved');
  const [demoProfile, setDemoProfile] = useState<'residential' | 'datacenter' | 'highrisk' | null>(
    null
  );
  const [refreshTick, setRefreshTick] = useState(0);

  const { data: cfg } = useQuery({
    queryKey: ['public-config'],
    queryFn: fetchPublicConfig,
    staleTime: 5 * 60_000,
  });

  const { data: recentReports = [] } = useQuery({
    queryKey: ['recent-reports'],
    queryFn: fetchRecentReports,
    staleTime: 30_000,
  });

  const { data: demoReport, isFetching: demoLoading } = useQuery({
    queryKey: ['demo-report', demoProfile],
    queryFn: () => fetchDemoReport(demoProfile!),
    enabled: Boolean(demoProfile),
    staleTime: Infinity,
  });

  // SSE streaming probe for 'self' and 'ip' modes
  useEffect(() => {
    if (mode === 'saved' || demoProfile) {
      setStreamLoading(false);
      return;
    }
    setStreamLoading(true);
    setStreamError(null);
    setStreamStage('正在建立实时探测通道...');

    const unsub = subscribeProbeStream(
      { ip: targetIp, refresh: refreshTick > 0 },
      {
        onStage: (stage) => {
          const map: Record<string, string> = {
            local_geo: '本地 GeoLite2 命中，继续并发探测...',
            rdap: '已完成 RIR/RDAP 注册地与原生 IP 校验...',
            dnsbl: '已完成 16 组 DNSBL 实时黑名单扫描...',
            providers: '已完成多源 ISP 类型与风控聚合...',
          };
          setStreamStage(map[stage] ?? `阶段完成: ${stage}`);
        },
        onComplete: (rep) => {
          setStreamReport(rep);
          setStreamLoading(false);
          setStreamStage('');
        },
        onError: (err) => {
          setStreamError({ code: err.error, message: err.message });
          setStreamLoading(false);
          setStreamStage('');
        },
      }
    );

    return unsub;
  }, [mode, targetIp, demoProfile, refreshTick]);

  const activeReport: ProbeReport | null = demoProfile
    ? (demoReport ?? null)
    : mode === 'saved'
      ? (savedReport ?? null)
      : streamReport;

  // Browser-side parallel probes (only meaningful when visiting live in 'self' mode or leak/fingerprint tabs)
  const { data: webrtc } = useQuery({
    queryKey: ['browser-webrtc', activeReport?.basic.ip],
    queryFn: () => probeWebRtcLeak(activeReport?.basic.ip),
    staleTime: 60_000,
  });

  const { data: fingerprint } = useQuery({
    queryKey: ['browser-fingerprint'],
    queryFn: probeBrowserFingerprint,
    staleTime: Infinity,
  });

  const { data: clientUnlocks, isLoading: loadingClientUnlocks } = useQuery({
    queryKey: ['client-service-latency'],
    queryFn: probeClientServiceLatency,
    enabled: mode === 'self' && !demoProfile,
    staleTime: 60_000,
  });

  const { data: routes } = useQuery({
    queryKey: ['multi-route-exits', cfg?.publicUrl],
    queryFn: () => probeMultiRouteExits(cfg),
    enabled: Boolean(cfg),
    staleTime: 60_000,
  });

  const { data: dnsLeak } = useQuery({
    queryKey: ['dns-leak', cfg?.dnsLeakEnabled, cfg?.dnsLeakDomain],
    queryFn: () => probeDnsLeak(cfg),
    enabled: Boolean(cfg),
    staleTime: 60_000,
  });

  const consistency = useMemo(() => {
    if (!activeReport) return undefined;
    return evaluateEnvironmentConsistency(
      activeReport.basic.usageCountryCode,
      activeReport.basic.timezone
    );
  }, [activeReport]);

  return (
    <div className="space-y-5">
      {/* Demo / Mode Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="inline-flex items-center gap-1 text-xs text-zinc-500">
            <Sparkles className="w-3.5 h-3.5 text-emerald-400" />
            <span>快速演示场景:</span>
          </span>
          {(
            [
              ['residential', '原生家宽 (图例)'],
              ['datacenter', '广播机房 VPS'],
              ['highrisk', '高危代理/Tor'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setDemoProfile(demoProfile === key ? null : key)}
              className={`px-2.5 py-1 rounded-lg text-xs border transition ${
                demoProfile === key
                  ? 'bg-emerald-500/18 text-emerald-300 border-emerald-500/35'
                  : 'bg-white/[0.03] hover:bg-white/[0.07] text-zinc-300 border-white/8'
              }`}
            >
              {label}
            </button>
          ))}
          {demoProfile && (
            <button
              type="button"
              onClick={() => setDemoProfile(null)}
              className="px-2 py-1 text-xs text-zinc-400 hover:text-zinc-200 underline"
            >
              退出演示
            </button>
          )}
        </div>

        <div className="flex items-center gap-2">
          {mode !== 'saved' && !demoProfile && (
            <button
              type="button"
              onClick={() => setRefreshTick((t) => t + 1)}
              disabled={streamLoading}
              className="inline-flex items-center gap-1.5 rounded-lg bg-white/5 hover:bg-white/10 border border-white/8 px-3 py-1.5 text-xs text-zinc-200 transition disabled:opacity-50"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${streamLoading ? 'animate-spin' : ''}`} />
              <span>强制重测</span>
            </button>
          )}
        </div>
      </div>

      {/* Private IP or Network Error Notice */}
      {streamError && !demoProfile && (
        <div className="card-surface p-5 border-amber-500/30 bg-amber-500/[0.05] space-y-3">
          <div className="text-sm font-medium text-amber-300">{streamError.message}</div>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => setDemoProfile('residential')}
              className="px-3 py-1.5 rounded-lg text-xs bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 hover:bg-emerald-500/30 transition"
            >
              预览「加拿大原生家宽」完整报告
            </button>
            <button
              type="button"
              onClick={() => void navigate({ to: '/ip/$addr', params: { addr: '1.1.1.1' } })}
              className="px-3 py-1.5 rounded-lg text-xs bg-white/8 text-zinc-200 border border-white/10 hover:bg-white/12 transition"
            >
              实时探测 1.1.1.1
            </button>
            <button
              type="button"
              onClick={() => void navigate({ to: '/ip/$addr', params: { addr: '8.8.8.8' } })}
              className="px-3 py-1.5 rounded-lg text-xs bg-white/8 text-zinc-200 border border-white/10 hover:bg-white/12 transition"
            >
              实时探测 8.8.8.8
            </button>
          </div>
        </div>
      )}

      {/* Loading Indicator */}
      {(streamLoading || demoLoading) && !activeReport && (
        <div className="card-surface p-10 flex flex-col items-center justify-center gap-3 text-zinc-400">
          <Loader2 className="w-6 h-6 animate-spin text-emerald-400" />
          <div className="text-sm text-zinc-200">正在多源并发探测 IP 质量与风险...</div>
          {streamStage && <div className="text-xs text-zinc-500">{streamStage}</div>}
        </div>
      )}

      {/* Main Results */}
      {activeReport && (
        <>
          <PurityBanner report={activeReport} />

          {/* Navigation Tabs (URL-synced via TanStack Router Search Params) */}
          <div className="flex flex-wrap gap-1.5 p-1 rounded-xl bg-[#111318] border border-white/8">
            {TABS.map(({ id, label, icon: Icon }) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => onTabChange(id)}
                  className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium transition ${
                    active
                      ? 'bg-white/10 text-zinc-100 shadow-sm'
                      : 'text-zinc-400 hover:text-zinc-200 hover:bg-white/[0.04]'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>

          {activeTab === 'overview' && (
            <IpQualityCard
              report={activeReport}
              clientUnlocks={mode === 'self' && !demoProfile ? clientUnlocks : undefined}
              loadingClientUnlocks={mode === 'self' && !demoProfile && loadingClientUnlocks}
            />
          )}

          {activeTab === 'compare' && <GeoAndDnsblPanel report={activeReport} />}

          {activeTab === 'leak' && (
            <LeakAndRoutingPanel
              report={activeReport}
              webrtc={webrtc}
              consistency={consistency}
              routes={routes}
              dnsLeak={dnsLeak}
            />
          )}

          {activeTab === 'fingerprint' && <FingerprintPanel fp={fingerprint} />}

          {activeTab === 'agent' && (
            <AgentAndMailPanel cfg={cfg} report={activeReport} recentReports={recentReports} />
          )}
        </>
      )}
    </div>
  );
}
