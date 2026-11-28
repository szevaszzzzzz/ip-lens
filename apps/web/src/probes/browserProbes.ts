import { expectedLangsForCountry, type PublicConfig, type ServiceUnlockItem } from '@ip-lens/shared';

export interface WebRtcLeakResult {
  supported: boolean;
  publicIps: string[];
  localIps: string[];
  mdnsHosts: string[];
  leaked: boolean;
  status: 'safe' | 'leaked' | 'unsupported';
}

export async function probeWebRtcLeak(httpIp?: string): Promise<WebRtcLeakResult> {
  if (typeof window === 'undefined' || typeof RTCPeerConnection === 'undefined') {
    return {
      supported: false,
      publicIps: [],
      localIps: [],
      mdnsHosts: [],
      leaked: false,
      status: 'unsupported',
    };
  }

  const publicSet = new Set<string>();
  const localSet = new Set<string>();
  const mdnsSet = new Set<string>();

  const isLocalIp = (ip: string) =>
    /^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fc|fd)/i.test(ip);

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
        const cand = event.candidate.candidate;
        const mdnsMatch = cand.match(/([a-f0-9-]+\.local)/i);
        if (mdnsMatch?.[1]) mdnsSet.add(mdnsMatch[1]);

        const ipMatches = cand.match(
          /((?:\d{1,3}\.){3}\d{1,3}|(?:[a-f0-9]{1,4}:){2,7}[a-f0-9]{1,4})/gi
        );
        if (ipMatches) {
          for (const ip of ipMatches) {
            if (ip === '0.0.0.0' || ip === '::') continue;
            if (isLocalIp(ip)) localSet.add(ip);
            else publicSet.add(ip);
          }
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
      leaked: false,
      status: 'unsupported',
    };
  }

  const publicIps = [...publicSet];
  const localIps = [...localSet];
  const mdnsHosts = [...mdnsSet];
  const leaked = httpIp
    ? publicIps.some((ip) => ip !== httpIp)
    : publicIps.length > 1;

  return {
    supported: true,
    publicIps,
    localIps,
    mdnsHosts,
    leaked,
    status: leaked ? 'leaked' : 'safe',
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

const CLIENT_SERVICE_TARGETS: Array<{
  id: string;
  name: string;
  category: ServiceUnlockItem['category'];
  url: string;
}> = [
  { id: 'chatgpt', name: 'ChatGPT', category: 'ai', url: 'https://chatgpt.com/favicon.ico' },
  { id: 'claude', name: 'Claude', category: 'ai', url: 'https://claude.ai/favicon.ico' },
  { id: 'disneyplus', name: 'DisneyPlus', category: 'streaming', url: 'https://www.disneyplus.com/favicon.ico' },
  { id: 'gemini', name: 'Gemini', category: 'ai', url: 'https://gemini.google.com/favicon.ico' },
  { id: 'netflix', name: 'Netflix', category: 'streaming', url: 'https://www.netflix.com/favicon.ico' },
  { id: 'primevideo', name: 'PrimeVideo', category: 'streaming', url: 'https://www.primevideo.com/favicon.ico' },
  { id: 'reddit', name: 'Reddit', category: 'social', url: 'https://www.reddit.com/favicon.ico' },
  { id: 'tiktok', name: 'TikTok', category: 'social', url: 'https://www.tiktok.com/favicon.ico' },
  { id: 'youtube', name: 'YouTube', category: 'streaming', url: 'https://www.youtube.com/favicon.ico' },
];

export async function probeClientServiceLatency(): Promise<ServiceUnlockItem[]> {
  return Promise.all(
    CLIENT_SERVICE_TARGETS.map(async (target): Promise<ServiceUnlockItem> => {
      const start = performance.now();
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 3500);
      try {
        await fetch(`${target.url}?_t=${Date.now()}`, {
          mode: 'no-cors',
          cache: 'no-store',
          signal: controller.signal,
        });
        const latencyMs = Math.round(performance.now() - start);
        return {
          id: target.id,
          name: target.name,
          category: target.category,
          status: 'reachable',
          region: null,
          detail: `连通 · ${latencyMs}ms`,
          latencyMs,
          mode: 'client_latency',
        };
      } catch {
        return {
          id: target.id,
          name: target.name,
          category: target.category,
          status: 'unreachable',
          region: null,
          detail: '不可达 / 超时',
          latencyMs: null,
          mode: 'client_latency',
        };
      } finally {
        clearTimeout(timer);
      }
    })
  );
}

export interface RouteEchoResult {
  label: string;
  ip: string | null;
  latencyMs: number | null;
  status: 'ok' | 'unconfigured' | 'error';
}

export async function probeMultiRouteExits(cfg?: PublicConfig): Promise<RouteEchoResult[]> {
  const targets: Array<{ label: string; url: string | null }> = [
    { label: '当前主站出口', url: '/api/echo' },
    { label: '强制 IPv4 出口', url: cfg?.echoEndpoints.ipv4 ?? null },
    { label: '强制 IPv6 出口', url: cfg?.echoEndpoints.ipv6 ?? null },
    { label: '国内直连分流', url: cfg?.echoEndpoints.cn ?? null },
    { label: 'Cloudflare 节点', url: cfg?.echoEndpoints.cf ?? null },
  ];

  return Promise.all(
    targets.map(async (t): Promise<RouteEchoResult> => {
      if (!t.url) {
        return { label: t.label, ip: null, latencyMs: null, status: 'unconfigured' };
      }
      const start = performance.now();
      try {
        const res = await fetch(t.url, { cache: 'no-store', signal: AbortSignal.timeout(3000) });
        const data = (await res.json()) as { ip?: string };
        return {
          label: t.label,
          ip: data.ip ?? null,
          latencyMs: Math.round(performance.now() - start),
          status: data.ip ? 'ok' : 'error',
        };
      } catch {
        return { label: t.label, ip: null, latencyMs: null, status: 'error' };
      }
    })
  );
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
    const res = await fetch(`/api/dns-leak/${token}`);
    if (!res.ok) return { enabled: true, token, resolvers: [] };
    const data = (await res.json()) as DnsLeakProbeResult;
    return data;
  } catch {
    return { enabled: true, token, resolvers: [] };
  }
}
