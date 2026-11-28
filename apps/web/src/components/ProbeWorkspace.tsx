import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { Loader2, RefreshCw } from 'lucide-react';
import type { ProbeReport } from '@ip-lens/shared';
import {
  fetchDemoReport,
  fetchPublicConfig,
  fetchRecentReports,
  subscribeProbeStream,
} from '../lib/api';
import { localizeStreamError, useI18n } from '../lib/i18n';
import {
  evaluateEnvironmentConsistency,
  probeBrowserFingerprint,
  probeClientServiceLatency,
  probeDnsLeak,
  probeMultiRouteExits,
  probeWebRtcLeak,
} from '../probes/browserProbes';
import { CartographicHero } from './CartographicHero';
import { TechnicalDetailsGrid } from './TechnicalDetailsGrid';

export type WorkspaceTab = 'risk' | 'geo' | 'agent';

export function ProbeWorkspace({
  mode,
  targetIp,
  savedReport,
}: {
  mode: 'self' | 'ip' | 'saved';
  targetIp?: string;
  savedReport?: ProbeReport;
  activeTab?: WorkspaceTab;
  onTabChange?: (tab: WorkspaceTab) => void;
}) {
  const { lang } = useI18n();
  const navigate = useNavigate();
  const detailsRef = useRef<HTMLDivElement | null>(null);
  const agentRef = useRef<HTMLDivElement | null>(null);

  const [streamReport, setStreamReport] = useState<ProbeReport | null>(null);
  const [streamStageKey, setStreamStageKey] = useState<string>('');
  const [streamError, setStreamError] = useState<{
    code?: string;
    message: string;
    ip?: string;
  } | null>(null);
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

  useEffect(() => {
    if (mode === 'saved' || demoProfile) {
      setStreamLoading(false);
      return;
    }
    setStreamLoading(true);
    setStreamError(null);
    setStreamStageKey('connecting');

    const unsub = subscribeProbeStream(
      { ip: targetIp, refresh: refreshTick > 0 },
      {
        onStage: (stage) => {
          setStreamStageKey(stage);
        },
        onComplete: (rep) => {
          setStreamReport(rep);
          setStreamLoading(false);
          setStreamStageKey('');
        },
        onError: (err) => {
          setStreamError({ code: err.error, message: err.message, ip: err.ip });
          setStreamLoading(false);
          setStreamStageKey('');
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

  const isSelfMode = mode === 'self' && !demoProfile;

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
    enabled: isSelfMode,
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

  const streamStageLabel = useMemo(() => {
    const zhMap: Record<string, string> = {
      connecting: '正在连接实时探测流...',
      local_geo: '命中本地离线 IP 库...',
      rdap: '已完成 RIR / RDAP 注册归属校验...',
      dnsbl: '已完成实时 UDP DNSBL 黑名单扫描...',
      providers: '已完成多源风控与网络类型聚合...',
    };
    const enMap: Record<string, string> = {
      connecting: 'Connecting to probe stream...',
      local_geo: 'Local MMDB hit...',
      rdap: 'RIR / RDAP registration verified...',
      dnsbl: 'Realtime UDP DNSBL blacklists scanned...',
      providers: 'Multi-source threat & ISP aggregated...',
    };
    const map = lang === 'zh' ? zhMap : enMap;
    return (
      map[streamStageKey] ??
      (lang === 'zh' ? '正在聚合多源 IP 情报...' : 'Probing IP intelligence...')
    );
  }, [streamStageKey, lang]);

  const demoItems = [
    ['residential', lang === 'zh' ? '原生家宽' : 'Residential'],
    ['datacenter', lang === 'zh' ? '机房 VPS' : 'Datacenter'],
    ['highrisk', lang === 'zh' ? '高危代理' : 'High-Risk'],
  ] as const;

  return (
    <div className="w-full">
      {/* Ultra-thin top utility bar */}
      <div className="w-full bg-[#fafafa] border-b border-neutral-200/90 px-5 sm:px-8 h-8 flex items-center justify-between gap-4 text-[11px] font-mono">
        <div className="flex items-center gap-3 overflow-x-auto whitespace-nowrap">
          <span className="text-blue-600 font-semibold">
            {lang === 'zh' ? '• 实时' : '• LIVE'}
          </span>
          <span className="text-neutral-500 hidden sm:inline">
            {cfg
              ? lang === 'zh'
                ? `已启用 ${cfg.configuredProviders.length} 个数据源`
                : `${cfg.configuredProviders.length} providers active`
              : lang === 'zh'
                ? '自建探测引擎'
                : 'Self-hosted engine'}
          </span>
          <span className="text-neutral-300">|</span>
          <span className="text-neutral-400">{lang === 'zh' ? '演示：' : 'DEMO:'}</span>
          {demoItems.map(([key, label]) => (
            <button
              key={key}
              type="button"
              onClick={() => setDemoProfile(demoProfile === key ? null : key)}
              className={`underline-offset-4 transition ${
                demoProfile === key
                  ? 'text-neutral-900 font-semibold underline'
                  : 'text-neutral-500 hover:text-neutral-900 hover:underline'
              }`}
            >
              {label}
            </button>
          ))}
          {demoProfile && (
            <button
              type="button"
              onClick={() => setDemoProfile(null)}
              className="text-rose-600 hover:underline"
            >
              {lang === 'zh' ? '[退出演示]' : '[Exit]'}
            </button>
          )}
        </div>

        {mode !== 'saved' && !demoProfile && (
          <button
            type="button"
            onClick={() => setRefreshTick((t) => t + 1)}
            disabled={streamLoading}
            className="shrink-0 inline-flex items-center gap-1.5 text-neutral-600 hover:text-neutral-950 transition disabled:opacity-40"
          >
            <RefreshCw className={`w-3 h-3 ${streamLoading ? 'animate-spin' : ''}`} />
            <span>{lang === 'zh' ? '刷新' : 'REFRESH'}</span>
          </button>
        )}
      </div>

      {/* Error / Private IP state */}
      {streamError && !demoProfile && (
        <div className="max-w-3xl mx-auto my-12 px-6 py-8 border border-neutral-200 bg-white space-y-4">
          <div className="text-[10px] font-mono uppercase tracking-widest text-amber-600">
            {lang === 'zh'
              ? '• 检测到局域网 / 保留地址'
              : '• LOCAL / PRIVATE NETWORK DETECTED'}
          </div>
          <div className="text-base font-semibold text-neutral-900">
            {localizeStreamError(streamError, lang)}
          </div>
          <div className="flex flex-wrap gap-2.5 pt-1">
            <button
              type="button"
              onClick={() => setDemoProfile('residential')}
              className="px-4 py-2 rounded-[2px] bg-neutral-900 text-white font-mono text-[11px] uppercase tracking-wider hover:bg-blue-600 transition"
            >
              {lang === 'zh' ? '预览演示地图 →' : 'Preview Demo Map →'}
            </button>
            <button
              type="button"
              onClick={() => void navigate({ to: '/ip/$addr', params: { addr: '34.146.217.92' } })}
              className="px-4 py-2 rounded-[2px] border border-neutral-300 text-neutral-800 font-mono text-[11px] hover:border-neutral-900 transition"
            >
              {lang === 'zh' ? '检测 34.146.217.92' : 'Inspect 34.146.217.92'}
            </button>
            <button
              type="button"
              onClick={() => void navigate({ to: '/ip/$addr', params: { addr: '1.1.1.1' } })}
              className="px-4 py-2 rounded-[2px] border border-neutral-300 text-neutral-800 font-mono text-[11px] hover:border-neutral-900 transition"
            >
              {lang === 'zh' ? '检测 1.1.1.1' : 'Inspect 1.1.1.1'}
            </button>
          </div>
        </div>
      )}

      {/* Loading state */}
      {(streamLoading || demoLoading) && !activeReport && (
        <div className="h-[640px] flex flex-col items-center justify-center gap-3 bg-[#fafafa] border-b border-neutral-200">
          <Loader2 className="w-5 h-5 animate-spin text-blue-600" />
          <div className="text-xs font-mono text-neutral-600">{streamStageLabel}</div>
        </div>
      )}

      {/* Full-bleed Cartographic Hero + Swiss Technical Details Sheet */}
      {activeReport && (
        <>
          <CartographicHero
            report={activeReport}
            cfg={cfg}
            isSelfMode={isSelfMode}
            webrtc={webrtc}
            consistency={consistency}
            clientUnlocks={isSelfMode ? clientUnlocks : undefined}
            onJumpDetails={() =>
              detailsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
            }
            onJumpAgent={() =>
              agentRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
            }
          />

          <TechnicalDetailsGrid
            report={activeReport}
            cfg={cfg}
            isSelfMode={isSelfMode}
            webrtc={webrtc}
            consistency={consistency}
            routes={routes}
            dnsLeak={dnsLeak}
            fingerprint={fingerprint}
            clientUnlocks={isSelfMode ? clientUnlocks : undefined}
            loadingClientUnlocks={isSelfMode && loadingClientUnlocks}
            recentReports={recentReports}
            detailsRef={detailsRef}
            agentRef={agentRef}
          />
        </>
      )}
    </div>
  );
}
