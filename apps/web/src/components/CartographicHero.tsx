import { useEffect, useMemo, useRef, useState } from 'react';
import maplibregl from 'maplibre-gl';
import { Check, Copy } from 'lucide-react';
import { countryName, type ProbeReport } from '@ip-lens/shared';
import { getIpKindLabel, useI18n } from '../lib/i18n';
import { AsnTraffic } from './AsnTraffic';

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

function cartographicStyle(_: maplibregl.StyleSpecification | undefined, style: maplibregl.StyleSpecification): maplibregl.StyleSpecification {
  return {
    ...style,
    layers: style.layers.flatMap((layer): maplibregl.LayerSpecification[] => {
      if (layer.type === 'symbol') {
        if (layer['source-layer'] === 'poi' || layer['source-layer'] === 'housenumber' || layer.id.includes('shield')) return [];
        if (layer['source-layer'] === 'place') {
          return [{ ...layer, paint: { ...layer.paint, 'text-color': '#586680' } }];
        }
      }
      if (layer.type === 'line' && layer['source-layer'] === 'transportation' &&
        /^(road|bridge|tunnel)_(motorway|link|secondary|trunk)/.test(layer.id)) {
        const color = layer.id.endsWith('_casing') ? '#c8d0db' : layer.id.includes('motorway') ? '#f4dfbe' : '#f9fafb';
        return [{ ...layer, paint: { ...layer.paint, 'line-color': color } }];
      }
      return [layer];
    }),
  };
}

function formatCoord(lat: number, lon: number): string {
  const latStr = `${Math.abs(lat).toFixed(4)}°${lat >= 0 ? 'N' : 'S'}`;
  const lonStr = `${Math.abs(lon).toFixed(4)}°${lon >= 0 ? 'E' : 'W'}`;
  return `${latStr}, ${lonStr}`;
}

function LocalClock({ timezone }: { timezone: string }) {
  const formatter = useMemo(() => {
    try {
      return new Intl.DateTimeFormat('en-GB', {
        timeStyle: 'medium',
        hourCycle: 'h23',
        timeZone: timezone,
      });
    } catch {
      return null;
    }
  }, [timezone]);
  const [now, setNow] = useState(() => new Date());
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 1000);
    return () => clearInterval(timer);
  }, []);
  return formatter && <span className="text-neutral-900">{formatter.format(now)}</span>;
}

export function CartographicHero({ report }: { report: ProbeReport }) {
  const { lang } = useI18n();
  const zh = lang === 'zh';
  const mapContainerRef = useRef<HTMLDivElement>(null);
  const mapInstanceRef = useRef<maplibregl.Map | null>(null);
  const markerRef = useRef<maplibregl.Marker | null>(null);
  const [mapUnavailable, setMapUnavailable] = useState(false);
  const [copied, setCopied] = useState(false);
  const copyTimer = useRef<number>(undefined);

  const { basic, verdict, purity, riskFlags } = report;
  const { latitude: lat, longitude: lon } = basic;
  const hasLocation = lat !== null && lon !== null;
  const country = countryName(basic.usageCountryCode, lang, basic.usageCountry);
  const place = [...new Set([basic.city, basic.region, country].filter(Boolean))].join(zh ? ' · ' : ', ');
  const networkKind = getIpKindLabel(verdict.ipKind, lang);

  useEffect(() => {
    const container = mapContainerRef.current;
    if (!container) return;
    let map: maplibregl.Map;
    try {
      map = new maplibregl.Map({
        container,
        center: [0, 20],
        zoom: 1,
        attributionControl: { compact: false },
        cooperativeGestures: true,
        dragRotate: false,
        pitchWithRotate: false,
      });
    } catch {
      setMapUnavailable(true);
      return;
    }

    map.scrollZoom.disable();
    map.touchZoomRotate.disableRotation();
    let fellBack = false;
    map.on('error', () => {
      if (map.getStyle() || fellBack) return;
      fellBack = true;
      map.setStyle(OSM_FALLBACK_STYLE);
    });
    map.setStyle(OPENFREEMAP_LIBERTY_STYLE, { transformStyle: cartographicStyle });
    mapInstanceRef.current = map;

    const observer = new ResizeObserver(() => map.resize());
    observer.observe(container);
    return () => {
      observer.disconnect();
      markerRef.current?.remove();
      markerRef.current = null;
      map.remove();
      mapInstanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const map = mapInstanceRef.current;
    if (!map) return;
    markerRef.current?.remove();
    markerRef.current = null;
    if (lat === null || lon === null) {
      map.jumpTo({ center: [0, 20], zoom: 1 });
      return;
    }

    const desktop = window.matchMedia('(min-width: 1024px)');
    const setCamera = () => {
      map.resize();
      const container = map.getContainer();
      map.easeTo({
        center: [lon, lat],
        zoom: desktop.matches ? 11.4 : 12.1,
        offset: desktop.matches ? [container.clientWidth * 0.035, container.clientHeight * 0.16] : [0, 0],
        duration: 0,
      });
    };
    setCamera();
    desktop.addEventListener('change', setCamera);
    const pin = document.createElement('div');
    pin.className = 'probe-map-pin';
    pin.setAttribute('aria-hidden', 'true');
    markerRef.current = new maplibregl.Marker({ element: pin, anchor: 'center' })
      .setLngLat([lon, lat])
      .addTo(map);
    return () => desktop.removeEventListener('change', setCamera);
  }, [lat, lon]);

  useEffect(() => () => window.clearTimeout(copyTimer.current), []);

  const copyIp = async () => {
    try {
      await navigator.clipboard.writeText(basic.ip);
      window.clearTimeout(copyTimer.current);
      setCopied(true);
      copyTimer.current = window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };

  const riskStatus = riskFlags.tor ? (zh ? '检测到 Tor 出口' : 'Tor exit detected')
    : riskFlags.vpn ? (zh ? '检测到 VPN' : 'VPN detected')
      : riskFlags.proxy ? (zh ? '检测到代理' : 'Proxy detected')
        : {
            clean: zh ? '未见明显风险' : 'No major flags',
            caution: zh ? '存在风险提示' : 'Caution',
            dirty: zh ? '检测到高风险' : 'High risk detected',
          }[verdict.status];
  const scoreColor = {
    clean: 'text-blue-700',
    caution: 'text-amber-800',
    dirty: 'text-rose-700',
  }[verdict.status];
  const copyIpLabel = copied ? (zh ? '已复制' : 'Copied') : (zh ? '复制 IP' : 'Copy IP');

  return (
    <section aria-labelledby="probe-ip-heading" className="probe-overview w-full border-b border-neutral-200">
      <div className="probe-map-stage">
        <div className="probe-map-identity">
          <p className="text-xs font-medium text-slate-600">
            {zh ? 'IP 质量检测' : 'IP quality report'}{' '}
            <span className="font-mono">· IPv{basic.version}</span>
          </p>
          <div className="mt-2 flex items-start gap-1.5 sm:items-center sm:gap-3">
            <h1 id="probe-ip-heading" className={`probe-map-address min-w-0 font-semibold ${basic.version === 6 ? 'probe-map-address-v6' : ''}`}>
              {basic.ip}
            </h1>
            <button type="button" title={copyIpLabel} aria-label={copyIpLabel} onClick={() => void copyIp()}
              className="inline-flex size-8 shrink-0 items-center justify-center rounded-xs text-slate-600 transition hover:bg-blue-50 hover:text-blue-700 focus-visible:outline-2 focus-visible:outline-blue-600"
            >
              {copied ? <Check aria-hidden="true" className="size-4 text-blue-700" /> : <Copy aria-hidden="true" className="size-4" />}
            </button>
          </div>
        </div>

        <div className="probe-map-score">
          <p className="text-xs font-medium text-slate-600">{zh ? 'IP 纯净度' : 'IP purity'}</p>
          <p className={`mt-1.5 flex items-baseline justify-end gap-1.5 leading-none tabular-nums lg:justify-start ${scoreColor}`}>
            <span className="probe-map-rating font-medium">{purity.purityScore}</span>
            <span className="font-mono text-xs text-slate-600">/100</span>
          </p>
          <p className={`mt-2 text-xs font-medium ${scoreColor}`}>{riskStatus}</p>
        </div>

        <div className="probe-map-layer" role="region" aria-label={zh ? 'IP 归属地图' : 'IP location map'}>
          <div ref={mapContainerRef} className="iplens-map iplens-map-hero" />
          <div aria-hidden="true" className="probe-map-grid" />
          {mapUnavailable && (
            <p className="absolute inset-0 grid place-items-center text-xs text-slate-600">
              {zh ? '地图暂不可用' : 'Map unavailable'}
            </p>
          )}
        </div>

        <div className="probe-map-network probe-map-callout">
          <h2 className="text-xs font-medium text-slate-600">{zh ? '所属网络' : 'Network'}</h2>
          <p className="mt-2 break-words text-sm font-semibold sm:text-base">
            {basic.asOrg ?? (zh ? '未知组织' : 'Unknown organization')}
          </p>
          <p className="mt-1.5 flex flex-wrap gap-x-2 gap-y-1 font-mono text-[11px] text-slate-700">
            {basic.asn && <span>{basic.asn}</span>}
            <span>{networkKind}</span>
            {basic.cidr && <span className="min-w-0 break-all">{basic.cidr}</span>}
          </p>
          <AsnTraffic asn={basic.asn} demo={report.sourceMode === 'demo'} />
        </div>

        <div className="probe-map-geography">
          <div className="probe-map-location probe-map-callout">
            <h2 className="text-xs font-medium text-slate-600">{zh ? '地理位置' : 'Location'}</h2>
            <p className="mt-2 break-words text-sm font-semibold">{place || (zh ? '归属地未知' : 'Location unknown')}</p>
            {hasLocation && <p className="mt-1 font-mono text-[11px] text-blue-800">{formatCoord(lat, lon)}</p>}
          </div>
          {basic.timezone && (
            <div className="probe-map-time probe-map-callout">
              <h2 className="text-xs font-medium text-slate-600">{zh ? '当地时间' : 'Local time'}</h2>
              <p className="mt-1 font-mono text-sm font-semibold tabular-nums"><LocalClock timezone={basic.timezone} /></p>
              <p className="mt-1 break-words font-mono text-[11px] text-slate-600">{basic.timezone}</p>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}
