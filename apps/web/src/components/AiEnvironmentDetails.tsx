import { RefreshCw } from 'lucide-react';
import { AI_ENVIRONMENT_SERVICES, type AiEnvironmentAssessment } from '@ip-lens/shared';
import { useI18n } from '../lib/i18n';

export function AiEnvironmentDetails({ assessment, checking, onRescan }: {
  assessment?: AiEnvironmentAssessment;
  checking: boolean;
  onRescan: () => void;
}) {
  const { lang } = useI18n();
  const zh = lang === 'zh';
  const signals = assessment?.signals;
  const unavailable = zh ? '未读取' : 'Unavailable';
  const noFonts = zh ? '未检测到' : 'None detected';
  const zones = signals?.offsetMinutes;
  const offset = zones === undefined ? unavailable : `UTC${zones < 0 ? '−' : '+'}${Math.floor(Math.abs(zones) / 60)}:${String(Math.abs(zones) % 60).padStart(2, '0')}`;
  const platform = signals?.emojiPlatform;
  const rows = [
    ['timezone', zh ? '系统时区' : 'System time zone', signals?.timezone || unavailable],
    ['languages', zh ? '浏览器语言' : 'Browser languages', signals?.languages.join(', ') || unavailable],
    ['fonts', zh ? '简体中文字体' : 'Simplified Chinese fonts', signals?.fonts?.join('、') || (signals?.fonts ? noFonts : unavailable)],
    ['locale', zh ? 'Intl 区域设置' : 'Intl locale', signals?.locale || unavailable],
    ['offset', zh ? '时区偏移' : 'UTC offset', offset],
    ['emoji', zh ? 'Emoji 风格（按平台推断）' : 'Emoji style (platform estimate)',
      platform === 'apple' ? 'Apple' : platform === 'android' ? 'Android' : platform === 'windows' ? 'Windows' : unavailable],
  ] as const;

  return (
    <section aria-labelledby="ai-environment-heading" className="min-w-0 space-y-3">
      <div className="flex items-center justify-between gap-2 border-b border-neutral-900 pb-2">
        <h2 id="ai-environment-heading" className="scroll-mt-16 text-xs font-mono font-semibold uppercase tracking-[0.08em]">
          {zh ? 'AI 本机环境检测' : 'Local AI environment'}
        </h2>
        <button type="button" disabled={checking} onClick={onRescan}
          className="inline-flex shrink-0 items-center gap-1 text-xs text-slate-700 hover:text-blue-700 focus-visible:outline-2 focus-visible:outline-blue-600 disabled:opacity-50"
        >
          <RefreshCw aria-hidden="true" className={`size-3 ${checking ? 'motion-safe:animate-spin' : ''}`} />
          {zh ? '重新扫描' : 'Rescan'}
        </button>
      </div>
      <p className="text-xs text-slate-600">
        {zh ? '本站按浏览器的区域相关设置加权评分。字体和 UTC+8 需有其他区域信号才加分，Emoji 风格仅供查看。'
          : 'IP-Lens weights browser locale signals. Fonts and UTC+8 count when other locale signals agree. Emoji style is display only.'}
      </p>
      {assessment ? (
        <table className="w-full table-fixed border-collapse text-xs">
          <thead>
            <tr className="border-b border-neutral-200 text-slate-600">
              <th scope="col" className="w-[49%] py-2 text-left font-medium">{zh ? '信号与实测值' : 'Signal and reading'}</th>
              {AI_ENVIRONMENT_SERVICES.map(([id, label]) => <th key={id} scope="col" className="py-2 text-right text-[10px] font-medium sm:text-xs">{label}</th>)}
            </tr>
          </thead>
          <tbody>
            {rows.map(([key, label, value]) => (
              <tr key={key} className="border-b border-neutral-100">
                <th scope="row" className="py-2.5 pr-2 text-left font-medium text-slate-800">
                  {label}
                  <div className="mt-1 text-[11px] font-normal text-slate-600 [overflow-wrap:anywhere]">{value}</div>
                </th>
                {assessment.points[key].map((point, index) => (
                  <td key={index} className={`text-right font-mono tabular-nums ${point > 0 ? 'font-semibold text-amber-800' : 'text-slate-600'}`}>
                    +{point}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
          <tfoot>
            <tr className="border-t border-neutral-200 font-semibold">
              <th scope="row" className="py-2.5 text-left">{zh ? '环境参考分' : 'Environment score'}</th>
              {AI_ENVIRONMENT_SERVICES.map(([id]) => <td key={id} className="text-right font-mono tabular-nums">{assessment.scores[id]}/100</td>)}
            </tr>
          </tfoot>
        </table>
      ) : (
        <p aria-live="polite" className="py-2 text-xs text-slate-600">{checking ? (zh ? '正在读取浏览器环境…' : 'Reading browser settings…') : unavailable}</p>
      )}
    </section>
  );
}
