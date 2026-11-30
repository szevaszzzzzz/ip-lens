import { useQuery } from '@tanstack/react-query';
import { normalizeTrafficAsn, type AsnTrafficResult } from '@ip-lens/shared';
import { useI18n } from '../lib/i18n';

export function AsnTraffic({ asn, demo }: { asn: string | null; demo: boolean }) {
  const { lang } = useI18n();
  const zh = lang === 'zh';
  const key = normalizeTrafficAsn(asn ?? '');
  const { data, isPending } = useQuery({
    queryKey: ['asn-traffic', key],
    enabled: Boolean(key) && !demo,
    staleTime: 60 * 60_000,
    retry: false,
    queryFn: async ({ signal }): Promise<AsnTrafficResult> => {
      const response = await fetch(`/api/asn-traffic?asn=${key}`, { signal });
      if (!response.ok) return { status: 'unavailable' };
      return response.json() as Promise<AsnTrafficResult>;
    },
  });

  if (demo || !key) return null;

  const label = zh ? '人机流量比' : 'Human / bot traffic';
  const windowLabel = zh ? 'ASN · 近 7 天 · HTML' : 'ASN · Last 7 days · HTML';
  const exactWindow = data?.status === 'ok' && data.startTime && data.endTime
    ? `${data.startTime.slice(0, 10)} → ${data.endTime.slice(0, 10)} UTC`
    : undefined;
  return (
    <div className="mt-3 max-w-64 text-[11px]">
      <div className="flex flex-wrap items-baseline gap-x-2">
        <span className="font-medium text-slate-700">{label}</span>
        <span className="text-slate-600" title={exactWindow}>{windowLabel}</span>
      </div>
      {data?.status === 'ok' ? (
        <>
          <div aria-hidden="true" className="mt-1 h-1 overflow-hidden rounded-xs bg-rose-400">
            <div className="h-full bg-emerald-600" style={{ width: `${data.human}%` }} />
          </div>
          <div className="mt-1 flex flex-wrap justify-between gap-x-2 font-mono tabular-nums">
            <span className="text-emerald-800">{zh ? '人工' : 'Human'} {data.human.toFixed(2)}%</span>
            <span className="text-rose-800">{zh ? '自动化' : 'Bot'} {data.automated.toFixed(2)}%</span>
          </div>
        </>
      ) : (
        <p className="mt-1 text-slate-600">
          {isPending ? (zh ? '获取中…' : 'Loading…')
            : data?.status === 'unconfigured' ? (zh ? 'Radar 未接入' : 'Radar not configured')
              : (zh ? '暂无统计' : 'No data')}
        </p>
      )}
      <a href={`https://radar.cloudflare.com/traffic/as${key}`} target="_blank" rel="noreferrer" className="mt-1 inline-block text-slate-600 underline-offset-2 hover:text-blue-700 hover:underline">
        Cloudflare Radar
      </a>
    </div>
  );
}
