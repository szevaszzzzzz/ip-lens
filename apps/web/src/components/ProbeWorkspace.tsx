import { useEffect, useId, useMemo, useState } from 'react';
import { useQueries, useQuery } from '@tanstack/react-query';
import { Loader2, RefreshCw } from 'lucide-react';
import type { ProbeReport } from '@ip-lens/shared';
import {
  fetchPublicConfig,
  fetchRecentReports,
  subscribeProbeStream,
} from '../lib/api';
import { localizeStreamError, useI18n } from '../lib/i18n';
import {
  CLIENT_SERVICE_TARGETS,
  evaluateEnvironmentConsistency,
  probeBrowserFingerprint,
  probeClientServiceLatency,
  probeCloudflareTrace,
  probeDnsLeak,
  probeMultiRouteExits,
  probePrimaryRoute,
  probeWebRtcLeak,
} from '../probes/browserProbes';
import { probeAiEnvironment } from '../probes/aiEnvironment';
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

  const [streamReport, setStreamReport] = useState<ProbeReport | null>(null);
  const [streamStageKey, setStreamStageKey] = useState<string>('');
  const [streamError, setStreamError] = useState<{
    code?: string;
    message: string;
    ip?: string;
  } | null>(null);
  const [streamLoading, setStreamLoading] = useState(mode !== 'saved');
  const [refreshTick, setRefreshTick] = useState(0);
  const workspaceId = useId();

  const { data: cfg, isPending: configLoading } = useQuery({
    queryKey: ['public-config'],
    queryFn: fetchPublicConfig,
    staleTime: 5 * 60_000,
  });

  const { data: recentReports = [] } = useQuery({
    queryKey: ['recent-reports'],
    queryFn: fetchRecentReports,
    staleTime: 30_000,
  });

  useEffect(() => {
    if (mode === 'saved') {
      setStreamLoading(false);
      return;
    }
    setStreamLoading(true);
    setStreamError(null);
    setStreamStageKey('connecting');

    let active = true;
    const unsub = subscribeProbeStream(
      { ip: targetIp, refresh: refreshTick > 0 },
      {
        onStage: (stage) => {
          if (!active) return;
          setStreamStageKey(stage);
        },
        onComplete: (rep) => {
          if (!active) return;
          setStreamReport(rep);
          setStreamLoading(false);
          setStreamStageKey('');
        },
        onError: (err) => {
          if (!active) return;
          setStreamError({ code: err.error, message: err.message, ip: err.ip });
          setStreamLoading(false);
          setStreamStageKey('');
        },
      }
    );

    return () => {
      active = false;
      unsub();
    };
  }, [mode, targetIp, refreshTick]);

  const activeReport = mode === 'saved' ? savedReport : streamReport;
  const isSelfMode = mode === 'self';
  const liveRunId = isSelfMode ? `${workspaceId}/${refreshTick}` : null;
  const liveQuery = {
    enabled: Boolean(liveRunId),
    staleTime: Infinity,
    retry: false,
  };

  const { data: webrtc } = useQuery({
    ...liveQuery,
    queryKey: ['browser-webrtc', liveRunId],
    queryFn: probeWebRtcLeak,
  });

  const { data: fingerprint } = useQuery({
    ...liveQuery,
    queryKey: ['browser-fingerprint', liveRunId],
    queryFn: probeBrowserFingerprint,
  });

  const aiEnvironment = useQuery({
    ...liveQuery,
    queryKey: ['ai-environment', liveRunId],
    queryFn: probeAiEnvironment,
  });

  const clientServiceQueries = useQueries({
    queries: CLIENT_SERVICE_TARGETS.map((target) => ({
      ...liveQuery,
      queryKey: ['client-service-latency', liveRunId, target.id],
      queryFn: () => probeClientServiceLatency(target),
    })),
  });
  const clientUnlocks = isSelfMode
    ? clientServiceQueries.flatMap(({ data }) => data ? [data] : [])
    : undefined;
  const clientProbes = isSelfMode
    ? Object.fromEntries(CLIENT_SERVICE_TARGETS.map(({ id }, index) => [id, clientServiceQueries[index]]))
    : undefined;
  const claudeExits = isSelfMode
    ? clientServiceQueries[CLIENT_SERVICE_TARGETS.findIndex(({ id }) => id === 'claude')]?.data?.claudeExits
    : undefined;
  const claudeExitDiffers = Boolean(claudeExits?.ai?.ip && claudeExits.com?.ip && claudeExits.ai.ip !== claudeExits.com.ip);

  const { data: primaryRoute } = useQuery({
    ...liveQuery,
    queryKey: ['primary-route', liveRunId],
    queryFn: probePrimaryRoute,
  });
  const { data: edgeTrace } = useQuery({
    ...liveQuery,
    queryKey: ['cloudflare-trace', liveRunId],
    queryFn: probeCloudflareTrace,
    enabled: Boolean(liveRunId && primaryRoute && !primaryRoute.cloudflare),
  });
  const cloudflare = primaryRoute?.cloudflare ?? edgeTrace;
  const webrtcExitDiffers = primaryRoute?.ip && webrtc?.publicIps.length
    ? webrtc.publicIps.some((ip) => ip !== primaryRoute.ip)
    : null;
  const { data: routes } = useQuery({
    ...liveQuery,
    queryKey: ['multi-route-exits', liveRunId],
    queryFn: () => probeMultiRouteExits(cfg!),
    enabled: Boolean(liveRunId && cfg),
  });

  const { data: dnsLeak } = useQuery({
    ...liveQuery,
    queryKey: ['dns-leak', liveRunId],
    queryFn: () => probeDnsLeak(cfg),
    enabled: Boolean(liveRunId && cfg),
  });

  const consistency = useMemo(() => {
    if (!activeReport || !liveRunId) return undefined;
    return evaluateEnvironmentConsistency(
      activeReport.basic.usageCountryCode,
      activeReport.basic.timezone
    );
  }, [activeReport, liveRunId]);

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

  const zh = lang === 'zh';
  const refreshLabel = zh ? '刷新检测' : 'Refresh check';
  const refreshButton = mode !== 'saved' && (
    <button
      type="button"
      aria-label={refreshLabel}
      title={refreshLabel}
      onClick={() => {
        setStreamLoading(true);
        setRefreshTick((tick) => tick + 1);
      }}
      disabled={streamLoading}
      className="inline-flex min-h-9 items-center gap-1.5 text-xs text-slate-700 hover:text-blue-700 focus-visible:outline-2 focus-visible:outline-blue-600 disabled:opacity-50"
    >
      <RefreshCw aria-hidden="true" className={`size-3.5 ${streamLoading ? 'motion-safe:animate-spin' : ''}`} />
      <span className="hidden sm:inline">{zh ? '刷新' : 'Refresh'}</span>
    </button>
  );
  return (
    <div className="w-full">
      {streamError && (
        <div role="status" className="mx-auto max-w-3xl px-5 py-12 text-center text-sm text-neutral-700">
          <p>{localizeStreamError(streamError, lang)}</p>
          {refreshButton}
        </div>
      )}

      {streamLoading && !activeReport && (
        <div role="status" className="flex min-h-[60svh] flex-col items-center justify-center gap-3 bg-slate-50 text-xs text-slate-600">
          <Loader2 className="size-5 text-blue-600 motion-safe:animate-spin" aria-hidden="true" />
          {streamStageLabel}
        </div>
      )}

      {activeReport && (
        <>
          <CartographicHero report={activeReport} />

          <TechnicalDetailsGrid
            report={activeReport}
            cfg={cfg}
            environment={{
              liveRunId, primaryRoute, routes, cloudflare, claudeExits, webrtc, webrtcExitDiffers,
              consistency, dnsLeak, fingerprint, turnstileSiteKey: cfg?.turnstileSiteKey,
              configLoaded: Boolean(cfg), configLoading,
            }}
            claudeExitDiffers={claudeExitDiffers}
            aiEnvironment={liveRunId ? {
              assessment: aiEnvironment.data,
              checking: aiEnvironment.isFetching,
              onRescan: () => void aiEnvironment.refetch(),
            } : undefined}
            clientUnlocks={clientUnlocks}
            clientProbes={clientProbes}
            recentReports={recentReports}
          />
        </>
      )}
    </div>
  );
}
