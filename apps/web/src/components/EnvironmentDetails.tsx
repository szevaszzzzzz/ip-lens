import type { ReactNode } from 'react';
import { countryName, type CloudflareEdgeInfo } from '@ip-lens/shared';
import type {
  BrowserFingerprintResult,
  BrowserServiceProbeResult,
  ConsistencyCheckResult,
  DnsLeakProbeResult,
  RouteEchoResult,
  WebRtcLeakResult,
} from '../probes/browserProbes';
import { useI18n } from '../lib/i18n';
import { TurnstileDiagnostic } from './TurnstileDiagnostic';

export interface EnvironmentDetailsProps {
  liveRunId: string | null;
  primaryRoute?: RouteEchoResult;
  routes?: RouteEchoResult[];
  cloudflare?: CloudflareEdgeInfo | null;
  claudeExits?: BrowserServiceProbeResult['claudeExits'];
  webrtc?: WebRtcLeakResult;
  webrtcExitDiffers: boolean | null;
  consistency?: ConsistencyCheckResult;
  dnsLeak?: DnsLeakProbeResult;
  fingerprint?: BrowserFingerprintResult;
  turnstileSiteKey?: string;
  configLoaded: boolean;
  configLoading: boolean;
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-3 px-4 py-2.5">
      <dt className="text-neutral-500">{label}</dt>
      <dd className="break-words text-right font-mono text-neutral-800">{children}</dd>
    </div>
  );
}

export function EnvironmentDetails({
  liveRunId, primaryRoute, routes, cloudflare, claudeExits, webrtc, webrtcExitDiffers,
  consistency, dnsLeak, fingerprint, turnstileSiteKey, configLoaded, configLoading,
}: EnvironmentDetailsProps) {
  const { lang } = useI18n();
  const zh = lang === 'zh';
  const checking = zh ? '检测中…' : 'Checking…';
  const unknown = zh ? '未检测到' : 'No result';
  const unconfigured = zh ? '未配置' : 'Unconfigured';
  const edgePlace = cloudflare && [
    cloudflare.country && countryName(cloudflare.country, lang),
    ...new Set([cloudflare.region, cloudflare.city].filter(Boolean)),
  ].filter(Boolean).join(' · ');
  const connection = cloudflare && [cloudflare.httpProtocol, cloudflare.tlsVersion].filter(Boolean).join(' · ');
  const extraRoutes = routes?.filter((route) => route.status === 'ok');

  return (
    <section id="environment-details" aria-labelledby="environment-heading" className="scroll-mt-16 space-y-3">
      <h2 id="environment-heading" className="border-b border-neutral-900 pb-2 text-xs font-mono font-semibold uppercase tracking-[0.08em]">
        {zh ? '隐私与环境' : 'Privacy & Environment'}
      </h2>
      {!liveRunId ? (
        <p className="text-xs text-neutral-500">
          {zh ? '浏览器环境检测仅适用于本机。' : 'Browser environment checks are available for your own connection.'}
        </p>
      ) : (
        <dl className="divide-y divide-neutral-100 border border-neutral-200 text-xs">
          <Row label={zh ? 'HTTP 出口' : 'HTTP exit'}>{primaryRoute ? primaryRoute.ip ?? unknown : checking}</Row>
          <Row label={zh ? 'WebRTC 公网候选' : 'WebRTC public endpoints'}>
            {webrtc === undefined ? checking
              : !webrtc.supported ? (zh ? '浏览器不支持' : 'Unsupported')
                : webrtc.publicIps.length === 0 ? (zh ? '未发现公网候选' : 'No public candidates found')
                  : webrtc.publicIps.map((ip) => <div key={ip}>{ip}</div>)}
            {webrtcExitDiffers && <div className="text-amber-800">{zh ? '与 HTTP 出口不同' : 'Differs from HTTP exit'}</div>}
          </Row>
          {(['ai', 'com'] as const).map((domain) => {
            const exit = claudeExits?.[domain];
            return (
              <Row key={domain} label={`claude.${domain}`}>
                {claudeExits
                  ? [exit?.ip, exit?.country && countryName(exit.country, lang)].filter(Boolean).join(' · ') || unknown
                  : checking}
              </Row>
            );
          })}
          <Row label={zh ? 'DNS 解析器' : 'DNS resolvers'}>
            {dnsLeak
              ? !dnsLeak.enabled ? unconfigured
                : dnsLeak.resolvers.length
                  ? dnsLeak.resolvers.map((resolver) => (
                    <div key={resolver.resolverIp}>
                      {resolver.resolverIp}{resolver.countryCode ? ` · ${countryName(resolver.countryCode, lang, resolver.country ?? '')}` : ''}
                    </div>
                  ))
                  : (zh ? '未捕获解析器' : 'No resolvers observed')
              : configLoaded || configLoading ? checking : unknown}
          </Row>
          <Row label={zh ? '时区 / 语言' : 'Timezone / language'}>
            {consistency
              ? <>
                  <div>{consistency.browserTimezone} · {consistency.browserLang}</div>
                  {consistency.timezoneMatch === false && (
                    <div className="text-neutral-500">{zh ? 'IP 时区' : 'IP timezone'} · {consistency.ipTimezone}</div>
                  )}
                </>
              : checking}
          </Row>
          {fingerprint && (
            <Row label={zh ? '浏览器指纹' : 'Browser fingerprint'}>
              {fingerprint.compositeHash}{fingerprint.webdriver ? ' · WebDriver' : ''}
            </Row>
          )}
          {Boolean(extraRoutes?.length) && (
            <Row label={zh ? '其他出口' : 'Other routes'}>
              {extraRoutes?.map((route) => <div key={route.label}>{route.label} · {route.ip}</div>)}
            </Row>
          )}
          <Row label={zh ? 'Cloudflare 边缘' : 'Cloudflare edge'}>
            {cloudflare
              ? <>
                  <div>{[edgePlace, cloudflare.colo].filter(Boolean).join(' · ') || unknown}</div>
                  {cloudflare.asn && <div>AS{cloudflare.asn} {cloudflare.asOrganization}</div>}
                  {connection && <div>{connection}</div>}
                  <div className="text-neutral-500">{cloudflare.source === 'worker' ? 'Workers' : 'Trace'}</div>
                </>
              : cloudflare === null ? unknown : checking}
          </Row>
          <Row label={zh ? '自动化风险' : 'Bot risk'}>
            {cloudflare === undefined ? checking
              : cloudflare?.botScore == null ? (zh ? '未评分' : 'Unscored')
                : <>{100 - cloudflare.botScore}/100 <span className="text-neutral-500">(Bot Score {cloudflare.botScore})</span></>}
          </Row>
          {turnstileSiteKey
            ? <TurnstileDiagnostic key={`${liveRunId}/${turnstileSiteKey}`} siteKey={turnstileSiteKey} />
            : <Row label="Turnstile">{configLoaded ? unconfigured : configLoading ? checking : unknown}</Row>}
        </dl>
      )}
    </section>
  );
}
