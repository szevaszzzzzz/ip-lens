import {
  AI_SERVICE_PAGES,
  CHATGPT_WEB_PAGE,
  canonicalIp,
  expectedLangsForCountry,
  parseCloudflareTrace,
  type CloudflareEdgeInfo,
  type PublicConfig,
  type ServiceUnlockItem,
  type TraceObservation,
} from '@ip-lens/shared';

export interface WebRtcLeakResult {
  supported: boolean;
  publicIps: string[];
  localIps: string[];
  mdnsHosts: string[];
}

export async function probeWebRtcLeak(): Promise<WebRtcLeakResult> {
  if (typeof window === 'undefined' || typeof RTCPeerConnection === 'undefined') {
    return {
      supported: false,
      publicIps: [],
      localIps: [],
      mdnsHosts: [],
    };
  }

  const publicSet = new Set<string>();
  const localSet = new Set<string>();
  const mdnsSet = new Set<string>();

  const isLocalIp = (ip: string) =>
    /^(?:0\.|10\.|127\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|::1$|fe[89ab]|fc|fd)/i.test(ip);

  try {
    const pc = new RTCPeerConnection({
      iceServers: [
        { urls: 'stun:stun.l.google.com:19302' },
        { urls: 'stun:stun.cloudflare.com:3478' },
      ],
    });

    pc.createDataChannel('ip-lens-probe');

    await new Promise<void>((resolve) => {
      const timer = setTimeout(() => resolve(), 2500);
      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          clearTimeout(timer);
          resolve();
          return;
        }
        const candidate = event.candidate;
        const fields = candidate.candidate.split(/\s+/);
        const related = fields.indexOf('raddr', 8);
        for (const raw of [candidate.address || fields[4], candidate.relatedAddress || (related >= 0 ? fields[related + 1] : undefined)]) {
          if (!raw) continue;
          if (/\.local$/i.test(raw)) mdnsSet.add(raw);
          const ip = canonicalIp(raw);
          if (!ip || ip === '0.0.0.0' || ip === '::') continue;
          if (isLocalIp(ip)) localSet.add(ip);
          else publicSet.add(ip);
        }
      };

      void pc
        .createOffer()
        .then((offer) => pc.setLocalDescription(offer))
        .catch(() => {
          clearTimeout(timer);
          resolve();
        });
    });

    pc.close();
  } catch {
    return {
      supported: false,
      publicIps: [],
      localIps: [],
      mdnsHosts: [],
    };
  }

  const publicIps = [...publicSet];
  const localIps = [...localSet];
  const mdnsHosts = [...mdnsSet];
  return {
    supported: true,
    publicIps,
    localIps,
    mdnsHosts,
  };
}

async function sha256Short(input: string): Promise<string> {
  if (typeof crypto !== 'undefined' && crypto.subtle) {
    const data = new TextEncoder().encode(input);
    const buf = await crypto.subtle.digest('SHA-256', data);
    return [...new Uint8Array(buf)]
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('')
      .slice(0, 16);
  }
  let hash = 0;
  for (let i = 0; i < input.length; i++) {
    hash = (hash << 5) - hash + input.charCodeAt(i);
    hash |= 0;
  }
  return Math.abs(hash).toString(16).padStart(8, '0');
}

export interface BrowserFingerprintResult {
  compositeHash: string;
  canvasHash: string;
  webglVendor: string;
  webglRenderer: string;
  audioHash: string;
  timezone: string;
  utcOffsetMin: number;
  languages: string[];
  platform: string;
  hardwareConcurrency: number | null;
  deviceMemoryGb: number | null;
  screen: string;
  colorDepth: number;
  devicePixelRatio: number;
  touchPoints: number;
  webdriver: boolean;
  doNotTrack: string | null;
}

export async function probeBrowserFingerprint(): Promise<BrowserFingerprintResult> {
  // 1. Canvas 2D Fingerprint
  let canvasHash = 'unavailable';
  try {
    const canvas = document.createElement('canvas');
    canvas.width = 240;
    canvas.height = 50;
    const ctx = canvas.getContext('2d');
    if (ctx) {
      ctx.textBaseline = 'top';
      ctx.font = '14px Arial';
      ctx.fillStyle = '#18181b';
      ctx.fillRect(0, 0, 240, 50);
      ctx.fillStyle = '#10b981';
      ctx.fillText('IP-Lens Fingerprint 🚀 2026', 6, 8);
      ctx.strokeStyle = '#3b82f6';
      ctx.beginPath();
      ctx.arc(200, 25, 14, 0, Math.PI * 2);
      ctx.stroke();
      canvasHash = await sha256Short(canvas.toDataURL());
    }
  } catch {
    canvasHash = 'blocked';
  }

  // 2. WebGL Vendor & Renderer
  let webglVendor = 'unavailable';
  let webglRenderer = 'unavailable';
  try {
    const canvas = document.createElement('canvas');
    const gl =
      (canvas.getContext('webgl') as WebGLRenderingContext | null) ??
      (canvas.getContext('experimental-webgl') as WebGLRenderingContext | null);
    if (gl) {
      const ext = gl.getExtension('WEBGL_debug_renderer_info');
      if (ext) {
        webglVendor = String(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL) ?? 'unknown');
        webglRenderer = String(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL) ?? 'unknown');
      } else {
        webglVendor = String(gl.getParameter(gl.VENDOR) ?? 'unknown');
        webglRenderer = String(gl.getParameter(gl.RENDERER) ?? 'unknown');
      }
    }
  } catch {
    webglVendor = 'blocked';
    webglRenderer = 'blocked';
  }

  // 3. Lightweight AudioContext fingerprint
  let audioHash = 'unavailable';
  try {
    const AudioCtx =
      window.OfflineAudioContext ??
      (window as unknown as { webkitOfflineAudioContext?: typeof OfflineAudioContext })
        .webkitOfflineAudioContext;
    if (AudioCtx) {
      const ctx = new AudioCtx(1, 4096, 44100);
      const osc = ctx.createOscillator();
      osc.type = 'triangle';
      osc.frequency.value = 1000;
      const comp = ctx.createDynamicsCompressor();
      osc.connect(comp);
      comp.connect(ctx.destination);
      osc.start(0);
      const buffer = await ctx.startRendering();
      const slice = buffer.getChannelData(0).slice(1000, 1100);
      const sum = slice.reduce((acc, v) => acc + Math.abs(v), 0);
      audioHash = await sha256Short(sum.toFixed(12));
    }
  } catch {
    audioHash = 'blocked';
  }

  const timezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Unknown';
  const utcOffsetMin = -new Date().getTimezoneOffset();
  const languages = [...(navigator.languages ?? [navigator.language]).filter(Boolean)];
  const navAny = navigator as Navigator & { deviceMemory?: number };

  const compositeHash = await sha256Short(
    [
      canvasHash,
      webglVendor,
      webglRenderer,
      audioHash,
      timezone,
      languages.join(','),
      `${window.screen.width}x${window.screen.height}`,
      navigator.hardwareConcurrency ?? '',
    ].join('|')
  );

  return {
    compositeHash,
    canvasHash,
    webglVendor,
    webglRenderer,
    audioHash,
    timezone,
    utcOffsetMin,
    languages,
    platform: navigator.platform || 'Unknown',
    hardwareConcurrency: navigator.hardwareConcurrency ?? null,
    deviceMemoryGb: navAny.deviceMemory ?? null,
    screen: `${window.screen.width} × ${window.screen.height}`,
    colorDepth: window.screen.colorDepth,
    devicePixelRatio: window.devicePixelRatio || 1,
    touchPoints: navigator.maxTouchPoints ?? 0,
    webdriver: Boolean(navigator.webdriver),
    doNotTrack: navigator.doNotTrack ?? null,
  };
}

export interface ConsistencyCheckResult {
  timezoneMatch: boolean | null;
  languageMatch: boolean | null;
  browserTimezone: string;
  ipTimezone: string | null;
  browserLang: string;
  expectedLangs: string[];
  warnings: string[];
}

export function evaluateEnvironmentConsistency(
  geoCountryCode: string | null,
  ipTimezone: string | null
): ConsistencyCheckResult {
  const browserTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'Unknown';
  const browserLang = navigator.language || 'unknown';
  const expectedLangs = expectedLangsForCountry(geoCountryCode);

  const timezoneMatch = ipTimezone ? browserTimezone === ipTimezone : null;
  const primaryLang = browserLang.toLowerCase().split('-')[0] ?? '';
  const languageMatch =
    expectedLangs.length > 0 ? expectedLangs.includes(primaryLang) : null;

  const warnings: string[] = [];
  if (timezoneMatch === false) {
    warnings.push(`时区不一致：IP 归属时区为 ${ipTimezone}，系统时区为 ${browserTimezone}`);
  }
  if (languageMatch === false) {
    warnings.push(`语言不一致：IP 地区常用语言为 [${expectedLangs.join('/')}]，浏览器为 ${browserLang}`);
  }
  if (navigator.webdriver) {
    warnings.push('检测到 navigator.webdriver = true（自动化/无头浏览器特征）');
  }

  return {
    timezoneMatch,
    languageMatch,
    browserTimezone,
    ipTimezone,
    browserLang,
    expectedLangs,
    warnings,
  };
}

export const CLIENT_SERVICE_TARGETS: Array<{
  id: string;
  name: string;
  category: ServiceUnlockItem['category'];
  url: string;
  regionUrl?: string;
}> = [
  { ...CHATGPT_WEB_PAGE, category: 'ai' },
  ...AI_SERVICE_PAGES.map((service) => ({ ...service, category: 'ai' as const })),
  { id: 'github', name: 'GitHub', category: 'other', url: 'https://github.com/favicon.ico' },
  { id: 'youtube', name: 'YouTube', category: 'streaming', url: 'https://www.youtube.com/favicon.ico' },
  { id: 'netflix', name: 'Netflix', category: 'streaming', url: 'https://www.netflix.com/favicon.ico' },
  { id: 'reddit', name: 'Reddit', category: 'social', url: 'https://www.reddit.com/favicon.ico' },
  { id: 'disneyplus', name: 'DisneyPlus', category: 'streaming', url: 'https://www.disneyplus.com/favicon.ico' },
  { id: 'tiktok', name: 'TikTok', category: 'social', url: 'https://www.tiktok.com/favicon.ico' },
];

async function readTrace(url: URL, signal: AbortSignal): Promise<TraceObservation | null> {
  try {
    const response = await fetch(url, { cache: 'no-store', credentials: 'omit', signal, redirect: 'error' });
    return response.ok ? parseCloudflareTrace(await response.text(), url.hostname) : null;
  } catch {
    return null;
  }
}

export type BrowserServiceProbeResult = ServiceUnlockItem & {
  claudeExits?: { ai: TraceObservation | null; com: TraceObservation | null };
};

export async function probeClientServiceLatency(
  target: (typeof CLIENT_SERVICE_TARGETS)[number]
): Promise<BrowserServiceProbeResult> {
  const start = performance.now();
  const item = {
    id: target.id,
    name: target.name,
    category: target.category,
    mode: 'client_latency' as const,
  };
  const signal = AbortSignal.timeout(3500);
  const [latencyMs, primary, secondary] = await Promise.all([
    fetch(`${target.url}?_t=${Date.now()}`, {
      mode: 'no-cors',
      cache: 'no-store',
      signal,
    }).then(() => Math.round(performance.now() - start)).catch(() => null),
    target.regionUrl ? readTrace(new URL(target.regionUrl), signal) : null,
    target.id === 'claude' ? readTrace(new URL('https://claude.com/cdn-cgi/trace'), signal) : null,
  ]);
  return {
    ...item,
    status: latencyMs === null ? 'unreachable' : 'reachable',
    detail: latencyMs === null ? '不可达 / 超时' : `连通 · ${latencyMs}ms`,
    region: primary?.country ?? null,
    latencyMs,
    claudeExits: target.id === 'claude' ? { ai: primary, com: secondary } : undefined,
  };
}

export interface RouteEchoResult {
  label: string;
  ip: string | null;
  latencyMs: number | null;
  status: 'ok' | 'error';
  cloudflare?: CloudflareEdgeInfo | null;
}

async function probeRouteEcho(label: string, url: string): Promise<RouteEchoResult> {
  const start = performance.now();
  try {
    const res = await fetch(url, { cache: 'no-store', signal: AbortSignal.timeout(3000) });
    if (!res.ok) throw new Error('Echo failed');
    const data = (await res.json()) as { ip?: string; cloudflare?: CloudflareEdgeInfo | null };
    const ip = canonicalIp(data.ip ?? '');
    return {
      label,
      ip,
      latencyMs: Math.round(performance.now() - start),
      status: ip ? 'ok' : 'error',
      cloudflare: url === '/api/echo' ? data.cloudflare : undefined,
    };
  } catch {
    return { label, ip: null, latencyMs: null, status: 'error' };
  }
}

export function probePrimaryRoute(): Promise<RouteEchoResult> {
  return probeRouteEcho('当前主站出口', '/api/echo');
}

export async function probeMultiRouteExits(cfg: PublicConfig): Promise<RouteEchoResult[]> {
  const targets = [
    { label: 'IPv4', url: cfg.echoEndpoints.ipv4 },
    { label: 'IPv6', url: cfg.echoEndpoints.ipv6 },
    { label: 'CN', url: cfg.echoEndpoints.cn },
    { label: 'CF', url: cfg.echoEndpoints.cf },
  ];
  return Promise.all(targets.flatMap(({ label, url }) => url ? [probeRouteEcho(label, url)] : []));
}

export async function probeCloudflareTrace(): Promise<CloudflareEdgeInfo | null> {
  const trace = await readTrace(new URL('/cdn-cgi/trace', location.origin), AbortSignal.timeout(3000));
  if (!trace?.colo) return null;
  return {
    source: 'trace',
    country: trace.country,
    colo: trace.colo,
    httpProtocol: trace.httpProtocol,
    tlsVersion: trace.tlsVersion,
    botScore: null,
  };
}

export interface DnsLeakProbeResult {
  enabled: boolean;
  token: string | null;
  resolvers: Array<{
    resolverIp: string;
    countryCode: string | null;
    country: string | null;
    asn: string | null;
    org: string | null;
  }>;
}

export async function probeDnsLeak(cfg?: PublicConfig): Promise<DnsLeakProbeResult> {
  if (!cfg?.dnsLeakEnabled || !cfg.dnsLeakDomain) {
    return { enabled: false, token: null, resolvers: [] };
  }
  const token = `ipl-${Math.random().toString(36).slice(2, 10)}`;
  // Trigger recursive DNS lookups via 3 random subdomains
  const triggers = [1, 2, 3].map((idx) =>
    fetch(`https://p${idx}.${token}.${cfg.dnsLeakDomain}/`, {
      mode: 'no-cors',
      cache: 'no-store',
      signal: AbortSignal.timeout(1500),
    }).catch(() => undefined)
  );
  await Promise.allSettled(triggers);
  await new Promise((r) => setTimeout(r, 400));

  try {
    const res = await fetch(`/api/dns-leak/${token}`, { signal: AbortSignal.timeout(3500) });
    if (!res.ok) return { enabled: true, token, resolvers: [] };
    const data = (await res.json()) as DnsLeakProbeResult;
    return data;
  } catch {
    return { enabled: true, token, resolvers: [] };
  }
}
