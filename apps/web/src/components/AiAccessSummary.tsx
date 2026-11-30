import type { UseQueryResult } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import {
  AI_SUMMARY_PAGES,
  countryFlag,
  countryName,
  evaluateAiStability,
  getAiDetectedRegion,
  type AiEnvironmentAssessment,
  type ProbeReport,
  type ServiceUnlockItem,
} from '@ip-lens/shared';
import { getAiReasonLabel, getAiStatusLabel, useI18n } from '../lib/i18n';

export type AiClientProbe = Pick<UseQueryResult<ServiceUnlockItem>, 'dataUpdatedAt' | 'isFetching' | 'refetch'>;

const statusStyle = {
  stable: { dot: 'bg-emerald-500', text: 'text-emerald-700' },
  caution: { dot: 'bg-amber-500', text: 'text-amber-800' },
  blocked: { dot: 'bg-rose-500', text: 'text-rose-700' },
};

const clockFormat = new Intl.DateTimeFormat('sv-SE', { timeStyle: 'medium' });
const dateFormat = new Intl.DateTimeFormat('sv-SE', { dateStyle: 'short', timeStyle: 'medium' });

export function AiAccessSummary({
  report,
  clientUnlocks,
  clientProbes,
  claudeExitDiffers,
  aiEnvironment,
}: {
  report: ProbeReport;
  clientUnlocks?: ServiceUnlockItem[];
  clientProbes?: Partial<Record<string, AiClientProbe>>;
  claudeExitDiffers?: boolean;
  aiEnvironment?: AiEnvironmentAssessment;
}) {
  const { lang } = useI18n();
  const { services } = evaluateAiStability({
    basic: report.basic,
    geoCompare: report.geoCompare,
    riskFlags: report.riskFlags,
    unlocks: report.unlocks,
    clientUnlocks,
  }, AI_SUMMARY_PAGES);

  return (
    <section aria-labelledby="ai-access-heading" className="min-w-0 p-5">
      <h2 id="ai-access-heading" className="text-[10px] font-mono tracking-[0.08em] uppercase text-neutral-500">
        {lang === 'zh' ? '01 / AI 访问风险' : '01 / AI ACCESS RISKS'}
      </h2>
      <ul className="mt-1 divide-y divide-neutral-200">
        {services.map((service) => {
          const probe = clientProbes?.[service.id];
          const environmentScore = service.id === 'codex' ? undefined : aiEnvironment?.scores[service.id];
          const checkedAt = probe?.dataUpdatedAt;
          const date = checkedAt ? new Date(checkedAt) : new Date(report.createdAt);
          const countryCode = report.sourceMode === 'demo'
            ? null
            : getAiDetectedRegion(
                service.id,
                clientUnlocks?.find((item) => item.id === service.id)?.region,
                report.unlocks.find((item) => item.id === service.id && item.mode !== 'client_latency')?.region
              );
          const unconfirmed = lang === 'zh' ? '地区未确认' : 'Region unconfirmed';
          const ipBased = !countryCode &&
            (service.reasonCode === 'supported_region' || service.reasonCode === 'unsupported_region');
          const reason = ipBased
            ? lang === 'zh' ? '按 IP 定位评估' : 'Based on IP geolocation'
            : getAiReasonLabel(service.reasonCode, lang);
          const timeLabel = checkedAt
            ? lang === 'zh' ? '检测时间' : 'Checked at'
            : lang === 'zh' ? '报告时间' : 'Report time';
          const refreshLabel = lang === 'zh' ? `重测 ${service.name}` : `Retest ${service.name}`;
          const { dot, text } = statusStyle[service.status];

          return (
            <li key={service.id} className="py-1.5">
              <div className="flex min-h-6 items-center gap-2">
                <h3 className="mr-auto text-xs font-semibold text-neutral-900">{service.name}</h3>
                <span className={`inline-flex shrink-0 items-center gap-1 font-mono text-[10px] ${text}`}>
                  <span aria-hidden="true" className={`size-1.5 rounded-full ${dot}`} />
                  {getAiStatusLabel(service.status, lang)}
                </span>
                <span
                  title={countryCode
                    ? `${lang === 'zh' ? '服务探针地区' : 'Service probe location'} · ${countryName(countryCode, lang)}`
                    : unconfirmed}
                  className="inline-flex min-w-8 shrink-0 items-center justify-end gap-1 font-mono text-[10px] text-neutral-600"
                >
                  {countryCode ? (
                    <>
                      <span aria-hidden="true">{countryFlag(countryCode)}</span>{countryCode}
                    </>
                  ) : (
                    <span aria-label={unconfirmed}>{lang === 'zh' ? '未确认' : 'Unknown'}</span>
                  )}
                </span>
                {probe && (
                  <button
                    type="button"
                    aria-label={refreshLabel}
                    title={refreshLabel}
                    onClick={() => void probe.refetch()}
                    disabled={probe.isFetching}
                    className="inline-flex size-6 shrink-0 items-center justify-center rounded-[2px] text-neutral-500 transition hover:bg-neutral-100 hover:text-blue-600 focus-visible:outline-2 focus-visible:outline-blue-600 disabled:text-neutral-400"
                  >
                    <RefreshCw aria-hidden="true" className={`size-3 ${probe.isFetching ? 'motion-safe:animate-spin' : ''}`} />
                  </button>
                )}
              </div>
              <div
                className="flex flex-wrap justify-between gap-x-2 font-mono text-[10px] text-neutral-600"
                aria-live="polite"
              >
                <span>
                  {reason}
                  {service.id === 'claude' && claudeExitDiffers && (
                    <span className="text-amber-800">{lang === 'zh' ? ' · 出口不同' : ' · Different exits'}</span>
                  )}
                </span>
                {environmentScore !== undefined && (
                  <a href="#ai-environment-heading" className="whitespace-nowrap text-blue-700 hover:underline">
                    {lang === 'zh' ? '环境' : 'Env'} {environmentScore}/100
                  </a>
                )}
                {probe?.isFetching ? (
                  <span className="ml-auto">{lang === 'zh' ? '检测中…' : 'Checking…'}</span>
                ) : (
                  <time
                    dateTime={date.toISOString()}
                    title={`${timeLabel} · ${dateFormat.format(date)}`}
                    className="ml-auto tabular-nums"
                  >
                    <span className="sr-only">{timeLabel}{' '}</span>
                    {clockFormat.format(date)}
                  </time>
                )}
              </div>
            </li>
          );
        })}
      </ul>
    </section>
  );
}
