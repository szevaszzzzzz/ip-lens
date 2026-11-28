import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react';
import maplibregl from 'maplibre-gl';
import { ArrowRight, Check, Copy } from 'lucide-react';
import {
  countryName,
  evaluateAiStability,
  type ProbeReport,
  type PublicConfig,
  type ServiceUnlockItem,
  type UiLang,
} from '@ip-lens/shared';
import {
  formatServiceUnlockDetail,
  getAiOverallHeadline,
  getIpKindLabel,
  useI18n,
} from '../lib/i18n';
import type { ConsistencyCheckResult, WebRtcLeakResult } from '../probes/browserProbes';

const OPENFREEMAP_LIBERTY_STYLE = 'https://tiles.openfreemap.org/styles/liberty';

const OSM_FALLBACK_STYLE: maplibregl.StyleSpecification = {
  version: 8,
  sources: {
    osm: {
      type: 'raster',
      tiles: ['https://tile.openstreetmap.org/{z}/{x}/{y}.png'],
      tileSize: 256,
      attribution: 'Map data © OpenStreetMap contributors',
    },
  },
  layers: [
    {
      id: 'osm-tiles',
      type: 'raster',
      source: 'osm',
      minzoom: 0,
      maxzoom: 19,
    },
  ],
};

function formatCoord(lat: number | null, lon: number | null): string {
  if (lat === null || lon === null) return '0.0000°N, 0.0000°E';
  const latStr = `${Math.abs(lat).toFixed(4)}°${lat >= 0 ? 'N' : 'S'}`;
  const lonStr = `${Math.abs(lon).toFixed(4)}°${lon >= 0 ? 'E' : 'W'}`;
  return `${latStr}, ${lonStr}`;
}

function getLiveLocalTime(tz: string | null): string {
  try {
    return new Intl.DateTimeFormat('en-GB', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
      timeZone: tz || 'UTC',
    }).format(new Date());
  } catch {
    return new Intl.DateTimeFormat('en-GB', {
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
      hour12: false,
    }).format(new Date());
  }
}

function buildHeroJson(
  report: ProbeReport,
  lang: UiLang,
  aiStability: ReturnType<typeof evaluateAiStability>,
  webrtc?: WebRtcLeakResult,
  consistency?: ConsistencyCheckResult,
  clientUnlocks?: ServiceUnlockItem[]
) {
  const activeScores = Object.fromEntries(
    report.riskScores
      .filter((r) => r.status === 'ok')
      .map((r) => [r.source.toLowerCase(), r.score ?? r.displayValue])
  );
  const serviceList = report.unlocks.length > 0 ? report.unlocks : (clientUnlocks ?? []);

  return {
    ip: report.basic.ip,
    ai_stability: Object.fromEntries(aiStability.services.map((s) => [s.id, s.status])),
    verdict: report.verdict.status,
    city: report.basic.city,
    region: report.basic.region,
    country_name: countryName(report.basic.usageCountryCode, lang, report.basic.usageCountry),
    country_code: report.basic.usageCountryCode,
    registration_country: report.basic.registrationCountryCode,
    is_native: report.basic.isNative,
    latitude: report.basic.latitude,
    longitude: report.basic.longitude,
    asn: {
      asn: report.basic.asn,
      name: report.basic.asOrg,
      route: report.basic.cidr,
      type: report.verdict.ipKind,
    },
    time_zone: report.basic.timezone,
    threat: {
      is_tor: report.riskFlags.tor ?? false,
      is_vpn: report.riskFlags.vpn ?? false,
      is_proxy: report.riskFlags.proxy ?? false,
      is_datacenter: report.riskFlags.datacenter ?? false,
      is_abuser: report.riskFlags.abuser ?? false,
      is_bogon: report.riskFlags.bogon ?? false,
      dnsbl_hits: report.dnsbl.listedCount,
      scores: activeScores,
    },
    privacy: {
      webrtc_leaked: webrtc?.leaked ?? false,
      timezone_match: consistency?.timezoneMatch ?? null,
      proxy_header_leak: report.requestMeta?.hasProxyHeaderLeak ?? false,
    },
    ...(serviceList.length > 0
      ? {
          services: Object.fromEntries(
            serviceList.map((s) => [s.id, formatServiceUnlockDetail(s, lang)])
          ),
        }
      : {}),
  };
}

function renderLightJsonLine(line: string): ReactNode {
  const tokenRegex =
    /("(\\u[a-zA-Z0-9]{4}|\\[^u]|[^\\"])*"(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d*)?(?:[eE][+-]?\d+)?)/g;
  const parts: ReactNode[] = [];
  let last = 0;
  let m: RegExpExecArray | null;
  let k = 0;

  while ((m = tokenRegex.exec(line)) !== null) {
    if (m.index > last) {
      parts.push(
        <span key={k++} className="text-neutral-400">
          {line.slice(last, m.index)}
        </span>
      );
    }
    const t = m[0];
    let cls = 'text-amber-700';
    if (t.startsWith('"')) {
      cls = t.endsWith(':') ? 'text-neutral-900 font-medium' : 'text-emerald-700';
    } else if (t === 'true') {
      cls = 'text-rose-600 font-semibold';
    } else if (t === 'false') {
      cls = 'text-blue-600';
    } else if (t === 'null') {
      cls = 'text-neutral-400';
    }
    parts.push(
      <span key={k++} className={cls}>
        {t}
      </span>
    );
    last = tokenRegex.lastIndex;
  }
  if (last < line.length) {
    parts.push(
      <span key={k++} className="text-neutral-400">
        {line.slice(last)}
      </span>
    );
  }
  return parts;
}

function createCrosshairElement(coordStr: string, placeLine: string): HTMLDivElement {
  const wrap = document.createElement('div');
  wrap.style.cssText = 'position:relative;width:0;height:0;pointer-events:none;';
  wrap.innerHTML = `
    <div style="position:absolute;left:0;top:0;width:48px;height:48px;border-radius:9999px;background:rgba(37,99,235,0.12);border:1px solid rgba(37,99,235,0.35);transform:translate(-50%,-50%);" class="crosshair-pulse"></div>
    <div style="position:absolute;left:0;top:0;width:30px;height:30px;border-radius:9999px;background:rgba(37,99,235,0.14);border:1.5px solid rgba(37,99,235,0.65);transform:translate(-50%,-50%);"></div>
    <div style="position:absolute;left:0;top:-30px;width:1px;height:60px;background:rgba(37,99,235,0.45);"></div>
    <div style="position:absolute;left:-30px;top:0;width:60px;height:1px;background:rgba(37,99,235,0.45);"></div>
    <div style="position:absolute;left:0;top:0;width:8px;height:8px;border-radius:9999px;background:#2563eb;border:2px solid #ffffff;box-shadow:0 0 10px rgba(37,99,235,0.7);transform:translate(-50%,-50%);"></div>
    <div style="position:absolute;left:26px;top:-14px;font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:10.5px;line-height:1.35;color:#2563eb;white-space:nowrap;text-shadow:0 1px 4px rgba(255,255,255,0.96),0 0 10px rgba(255,255,255,0.96);">
      <div style="font-weight:600;border-bottom:1px solid rgba(37,99,235,0.35);padding-bottom:1px;">${coordStr}</div>
      <div style="color:#475569;margin-top:2px;">${placeLine}</div>
    </div>
  `;
  return wrap;
}

export function CartographicHero({
  report,
  cfg,
  isSelfMode,
  webrtc,
  consistency,
  clientUnlocks,
  onJumpDetails,
  onJumpAgent,
}: {
  report: ProbeReport;
  cfg?: PublicConfig;
  isSelfMode?: boolean;
  webrtc?: WebRtcLeakResult;
  consistency?: ConsistencyCheckResult;
  clientUnlocks?: ServiceUnlockItem[];
  onJumpDetails: () => void;
  onJumpAgent: () => void;
}) {
  const { lang } = useI18n();
  const mapContainerRef = useRef<HTMLDivElement | null>(null);
  const mapInstanceRef = useRef<maplibregl.Map | null>(null);
  const markerRef = useRef<maplibregl.Marker | null>(null);

  const [copiedCurl, setCopiedCurl] = useState(false);
  const [copiedIp, setCopiedIp] = useState(false);
  const [rawMode, setRawMode] = useState(false);
  const [localClock, setLocalClock] = useState(() => getLiveLocalTime(report.basic.timezone));

  const lat = report.basic.latitude ?? 35.6895;
  const lon = report.basic.longitude ?? 139.6917;
  const coordStr = formatCoord(lat, lon);
  const origin =
    cfg?.publicUrl || (typeof window !== 'undefined' ? window.location.origin : 'http://127.0.0.1:3080');
  const curlCmd = `curl -s "${origin}/api/probe?ip=${report.basic.ip}"`;

  const usageCountryLabel = countryName(
    report.basic.usageCountryCode,
    lang,
    report.basic.usageCountry
  );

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

  useEffect(() => {
    setLocalClock(getLiveLocalTime(report.basic.timezone));
    const id = setInterval(() => {
      setLocalClock(getLiveLocalTime(report.basic.timezone));
    }, 1000);
    return () => clearInterval(id);
  }, [report.basic.timezone]);

  useEffect(() => {
    const el = mapContainerRef.current;
    if (!el) return;

    let loadedStyle = false;
    let fellBack = false;
    const offsetLon = window.innerWidth >= 1024 ? lon - 0.04 : lon;

    const map = new maplibregl.Map({
      container: el,
      style: OPENFREEMAP_LIBERTY_STYLE,
      center: [offsetLon, lat],
      zoom: 11.4,
      attributionControl: { compact: false },
      interactive: true,
    });

    map.scrollZoom.disable();

    map.on('styledata', () => {
      loadedStyle = true;
    });

    map.on('error', (ev) => {
      if (loadedStyle || fellBack) return;
      console.warn('[ip-lens] OpenFreeMap style failed, falling back to OSM:', ev?.error);
      fellBack = true;
      map.setStyle(OSM_FALLBACK_STYLE);
    });

    mapInstanceRef.current = map;

    const ro = new ResizeObserver(() => {
      map.resize();
    });
    ro.observe(el);

    return () => {
      ro.disconnect();
      markerRef.current?.remove();
      markerRef.current = null;
      map.remove();
      mapInstanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const map = mapInstanceRef.current;
    if (!map) return;

    const offsetLon = window.innerWidth >= 1024 ? lon - 0.04 : lon;
    map.flyTo({ center: [offsetLon, lat], zoom: 11.4, duration: 900, essential: true });

    if (markerRef.current) {
      markerRef.current.remove();
    }

    const placeLine =
      [report.basic.city || report.basic.region, report.basic.usageCountryCode]
        .filter(Boolean)
        .join(', ') || usageCountryLabel;

    const markerEl = createCrosshairElement(coordStr, placeLine);
    markerRef.current = new maplibregl.Marker({ element: markerEl, anchor: 'center' })
      .setLngLat([lon, lat])
      .addTo(map);
  }, [
    lat,
    lon,
    coordStr,
    report.basic.city,
    report.basic.region,
    report.basic.usageCountryCode,
    usageCountryLabel,
  ]);

  const jsonLines = useMemo(() => {
    const obj = rawMode
      ? report
      : buildHeroJson(report, lang, aiStability, webrtc, consistency, clientUnlocks);
    return JSON.stringify(obj, null, 2).split('\n');
  }, [rawMode, report, lang, aiStability, webrtc, consistency, clientUnlocks]);

  const copyCurl = async () => {
    try {
      await navigator.clipboard.writeText(curlCmd);
      setCopiedCurl(true);
      setTimeout(() => setCopiedCurl(false), 1500);
    } catch {
      // ignore
    }
  };

  const copyIp = async () => {
    try {
      await navigator.clipboard.writeText(report.basic.ip);
      setCopiedIp(true);
      setTimeout(() => setCopiedIp(false), 1500);
    } catch {
      // ignore
    }
  };

  const statusMeta = useMemo(() => {
    const { riskFlags, verdict } = report;
    if (riskFlags.tor) {
      return {
        dot: 'bg-rose-500',
        title: lang === 'zh' ? '检测到 Tor 出口' : 'Tor exit detected',
        sub: lang === 'zh' ? '匿名 Tor 中继节点' : 'Anonymous Tor relay',
      };
    }
    if (riskFlags.vpn) {
      return {
        dot: 'bg-amber-500',
        title: lang === 'zh' ? '检测到 VPN 节点' : 'VPN detected',
        sub: lang === 'zh' ? '多源确认代理/VPN 出口' : 'Anonymizing service in use',
      };
    }
    if (riskFlags.proxy) {
      return {
        dot: 'bg-amber-500',
        title: lang === 'zh' ? '检测到代理服务器' : 'Proxy detected',
        sub: lang === 'zh' ? '公共或共享代理节点' : 'Public or shared proxy node',
      };
    }
    if (verdict.status === 'dirty') {
      return {
        dot: 'bg-rose-500',
        title: lang === 'zh' ? '命中高危风控' : 'High risk flagged',
        sub: getAiOverallHeadline(aiStability.overall, lang),
      };
    }
    if (verdict.status === 'caution') {
      return {
        dot: 'bg-amber-500',
        title: lang === 'zh' ? '需留意预警' : 'Caution / Review',
        sub: getAiOverallHeadline(aiStability.overall, lang),
      };
    }
    if (riskFlags.datacenter || verdict.ipKind === 'datacenter') {
      return {
        dot: 'bg-blue-500',
        title: lang === 'zh' ? '纯净机房 IP' : 'Clean datacenter',
        sub:
          lang === 'zh'
            ? '机房段 · 无滥用与黑名单记录'
            : 'Hosting IP · No abuse flags',
      };
    }
    return {
      dot: 'bg-emerald-500',
      title: lang === 'zh' ? '纯净可用 IP' : 'Clean IP',
      sub:
        lang === 'zh'
          ? '无代理、VPN 或滥用记录'
          : 'No proxy, VPN or abuse flags',
    };
  }, [report, lang, aiStability.overall]);

  const locationPrimary =
    [report.basic.city || report.basic.region, usageCountryLabel]
      .filter(Boolean)
      .join(', ') || usageCountryLabel;

  const nativeBadge =
    report.basic.nativeLabel === 'native'
      ? lang === 'zh'
        ? '原生'
        : 'NATIVE'
      : report.basic.nativeLabel === 'broadcast'
        ? lang === 'zh'
          ? '广播'
          : 'BROADCAST'
        : '';

  return (
    <section className="relative w-full min-h-[650px] lg:h-[calc(100vh-88px)] lg:max-h-[860px] border-b border-neutral-200 overflow-hidden bg-[#f8fafc]">
      <div ref={mapContainerRef} className="iplens-map iplens-map-hero" />
      <div className="map-blueprint-grid pointer-events-none absolute inset-0 z-[1]" />
      <div className="hero-left-scrim pointer-events-none absolute inset-0 z-[2]" />

      {/* Layer 3: Floating Map Callout Cards */}
      <div className="pointer-events-none hidden lg:block absolute inset-0 z-[5]">
        <div className="map-callout pointer-events-auto absolute top-[12%] left-[58%] min-w-[175px] px-3.5 py-2.5">
          <div className="flex items-center gap-1.5 text-[9.5px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            <span className="w-1 h-1 rounded-full bg-blue-500" />
            <span>{lang === 'zh' ? '地理位置' : 'LOCATION'}</span>
            {!report.verdict.locationConsistent && (
              <span className="text-amber-600 ml-auto">
                {lang === 'zh' ? '漂移' : 'DRIFT'}
              </span>
            )}
          </div>
          <div className="mt-1 text-[13px] font-semibold text-neutral-900 leading-tight">
            {locationPrimary}
          </div>
          <div className="mt-0.5 text-[10px] font-mono text-neutral-500">{coordStr}</div>
        </div>

        <button
          type="button"
          onClick={copyIp}
          className="map-callout pointer-events-auto text-left absolute top-[48%] left-[34%] min-w-[185px] px-3.5 py-2.5 hover:border-blue-400 transition group"
          title={lang === 'zh' ? '点击复制 IP' : 'Click to copy IP'}
        >
          <div className="flex items-center justify-between gap-2 text-[9.5px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-1 h-1 rounded-full bg-blue-500" />
              <span>{lang === 'zh' ? '目标 IP' : 'TARGET IP'}</span>
            </span>
            <span className="text-neutral-400 group-hover:text-blue-600">
              {copiedIp ? (lang === 'zh' ? '已复制' : 'COPIED') : nativeBadge}
            </span>
          </div>
          <div className="mt-1 text-[13.5px] font-mono font-semibold text-neutral-900 leading-tight">
            {report.basic.ip}
          </div>
          <div className="mt-0.5 text-[10px] font-mono text-neutral-500">
            IPv{report.basic.version} · {report.basic.cidr ?? '-'}
          </div>
        </button>

        <div className="map-callout pointer-events-auto absolute top-[39%] right-[3%] max-w-[240px] px-3.5 py-2.5">
          <div className="flex items-center gap-1.5 text-[9.5px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            <span className="w-1 h-1 rounded-full bg-blue-500" />
            <span>{lang === 'zh' ? '所属网络' : 'NETWORK'}</span>
          </div>
          <div className="mt-1 text-[13px] font-semibold text-neutral-900 leading-tight truncate">
            {report.basic.asOrg ?? (lang === 'zh' ? '未知组织' : 'Unknown Org')}
          </div>
          <div className="mt-0.5 text-[10px] font-mono text-neutral-500 uppercase">
            {report.basic.asn ?? '-'} · {getIpKindLabel(report.verdict.ipKind, lang)}
          </div>
        </div>

        <div className="map-callout pointer-events-auto absolute top-[62%] left-[60%] min-w-[150px] px-3.5 py-2.5">
          <div className="flex items-center justify-between gap-2 text-[9.5px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-1 h-1 rounded-full bg-blue-500" />
              <span>{lang === 'zh' ? '当地时刻' : 'LOCAL TIME'}</span>
            </span>
            {consistency?.timezoneMatch === false && (
              <span
                className="text-amber-600"
                title={lang === 'zh' ? '与本机时区不一致' : 'Differs from system timezone'}
              >
                {lang === 'zh' ? '≠时区' : '≠TZ'}
              </span>
            )}
          </div>
          <div className="mt-1 text-[14px] font-mono font-semibold text-neutral-900 tabular-nums leading-tight">
            {localClock}
          </div>
          <div className="mt-0.5 text-[10px] font-mono text-neutral-500">
            {report.basic.timezone ?? 'UTC'}
          </div>
        </div>

        <div className="map-callout pointer-events-auto absolute bottom-[9%] right-[3%] min-w-[210px] px-3.5 py-2.5">
          <div className="flex items-center gap-1.5 text-[9.5px] font-mono tracking-[0.08em] uppercase text-neutral-400">
            <span className="w-1 h-1 rounded-full bg-blue-500" />
            <span>{lang === 'zh' ? '综合状态' : 'STATUS'}</span>
            <span className="ml-auto text-neutral-400">
              {lang === 'zh' ? '黑名单' : 'DNSBL'} {report.dnsbl.listedCount}/{report.dnsbl.checked}
            </span>
          </div>
          <div className="mt-1 flex items-center gap-1.5 text-[13px] font-semibold text-neutral-900 leading-tight">
            <span className={`w-2 h-2 rounded-full ${statusMeta.dot}`} />
            <span>{statusMeta.title}</span>
          </div>
          <div className="mt-0.5 text-[10.5px] text-neutral-500 truncate max-w-[225px]">
            {statusMeta.sub}
          </div>
        </div>
      </div>

      {/* Layer 4: Left Swiss Editorial Column */}
      <div className="relative z-[6] h-full w-full px-6 sm:px-10 py-8 flex flex-col justify-between pointer-events-none">
        <div className="w-full max-w-[340px] sm:max-w-[370px] pointer-events-auto flex flex-col">
          <h1 className="text-[36px] sm:text-[44px] font-semibold tracking-[-0.04em] leading-[1.08] text-[#111111]">
            {lang === 'zh' ? (
              <>
                全维洞察
                <br />
                任意 IP 质量
              </>
            ) : (
              <>
                Know everything
                <br />
                about any IP
              </>
            )}
          </h1>

          <p className="mt-3.5 text-[12px] leading-[1.65] font-mono text-neutral-500">
            {lang === 'zh' ? (
              <>
                地理归属、AI 稳定度、多源风控、代理与泄露体检 — 自建 API 耗时{' '}
                <span className="text-neutral-800">{report.durationMs}ms</span>。
              </>
            ) : (
              <>
                Geolocation, AI stability, threat intelligence, VPN/Proxy &amp; leak checks — from
                your self-hosted API in{' '}
                <span className="text-neutral-800">{report.durationMs}ms</span>.
              </>
            )}
          </p>

          <div className="mt-5 flex items-center justify-between gap-2 border-b border-neutral-200/90 pb-2">
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-neutral-700 truncate">
              <span className="text-neutral-400">$</span>
              <span className="truncate">curl /api/probe?ip={report.basic.ip}</span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={copyCurl}
                className="inline-flex items-center gap-1 text-[10px] font-mono tracking-wider uppercase text-neutral-500 hover:text-blue-600 transition"
              >
                {copiedCurl ? (
                  <Check className="w-3 h-3 text-emerald-600" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>
                  {copiedCurl
                    ? lang === 'zh'
                      ? '已复制'
                      : 'COPIED'
                    : lang === 'zh'
                      ? '复制'
                      : 'COPY'}
                </span>
              </button>
              <button
                type="button"
                onClick={() => setRawMode((v) => !v)}
                className="text-[10px] font-mono tracking-wider uppercase text-neutral-400 hover:text-neutral-900 transition"
              >
                {rawMode
                  ? lang === 'zh'
                    ? '精简'
                    : 'COMPACT'
                  : lang === 'zh'
                    ? '原始'
                    : 'RAW'}
              </button>
            </div>
          </div>

          <div className="thin-scroll mt-2.5 max-h-[280px] sm:max-h-[320px] overflow-y-auto pr-2 font-mono text-[11px] leading-[1.65]">
            <pre className="m-0">
              {jsonLines.map((line, i) => (
                <div key={i} className="whitespace-pre">
                  {renderLightJsonLine(line)}
                </div>
              ))}
            </pre>
          </div>
        </div>

        {/* Mobile summary strip */}
        <div className="grid grid-cols-2 gap-2 my-4 lg:hidden pointer-events-auto">
          <div className="map-callout px-3 py-2">
            <div className="text-[9px] font-mono uppercase text-neutral-400">
              {lang === 'zh' ? '• IP / 网络' : '• IP / NETWORK'}
            </div>
            <div className="text-xs font-mono font-semibold text-neutral-900 truncate">
              {report.basic.ip}
            </div>
            <div className="text-[10px] font-mono text-neutral-500 truncate">
              {report.basic.asOrg ?? '-'}
            </div>
          </div>
          <div className="map-callout px-3 py-2">
            <div className="text-[9px] font-mono uppercase text-neutral-400">
              {lang === 'zh' ? '• 状态' : '• STATUS'}
            </div>
            <div className="flex items-center gap-1.5 text-xs font-semibold text-neutral-900">
              <span className={`w-2 h-2 rounded-full ${statusMeta.dot}`} />
              <span className="truncate">{statusMeta.title}</span>
            </div>
            <div className="text-[10px] text-neutral-500 truncate">{locationPrimary}</div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 pointer-events-auto pt-2">
          <button
            type="button"
            onClick={onJumpDetails}
            className="inline-flex items-center gap-2.5 px-5 py-2.5 rounded-[2px] bg-white/95 border border-blue-600 text-blue-600 hover:bg-blue-600 hover:text-white font-mono text-[11px] font-medium tracking-[0.08em] uppercase transition"
          >
            <span>{lang === 'zh' ? '查看详细报告' : 'INSPECT DETAILS'}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <button
            type="button"
            onClick={onJumpAgent}
            className="inline-flex items-center gap-2.5 px-5 py-2.5 rounded-[2px] bg-white/95 border border-neutral-800 text-neutral-900 hover:bg-neutral-900 hover:text-white font-mono text-[11px] font-medium tracking-[0.08em] uppercase transition"
          >
            <span>{lang === 'zh' ? 'VPS 解锁探针' : 'VPS UNLOCK PROBE'}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>
    </section>
  );
}
