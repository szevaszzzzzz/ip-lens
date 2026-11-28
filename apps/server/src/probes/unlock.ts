import type { ServiceUnlockItem } from '@ip-lens/shared';
import { fetchText } from '../utils/http.ts';

async function checkChatGpt(): Promise<ServiceUnlockItem> {
  const trace = await fetchText('https://chatgpt.com/cdn-cgi/trace', { timeoutMs: 4500 });
  const loc = trace.text.match(/loc=([A-Z]{2})/)?.[1] ?? null;
  const page = await fetchText('https://ios.chat.openai.com/', { timeoutMs: 4500 });
  const blocked =
    !trace.ok ||
    page.status === 403 ||
    page.text.includes('unsupported_country') ||
    page.text.includes('VPN');
  return {
    id: 'chatgpt',
    name: 'ChatGPT',
    category: 'ai',
    status: blocked ? 'blocked' : 'unlocked',
    region: loc,
    detail: blocked ? '地区不支持或风控拦截' : loc ? `解锁 · ${loc}` : '解锁',
    latencyMs: page.latencyMs,
    mode: 'server',
  };
}

async function checkClaude(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://claude.ai/login', { timeoutMs: 4500, redirect: 'follow' });
  const blocked =
    !res.ok ||
    res.status === 403 ||
    res.url.includes('unavailable') ||
    res.text.includes('App unavailable');
  return {
    id: 'claude',
    name: 'Claude',
    category: 'ai',
    status: blocked ? 'blocked' : 'unlocked',
    region: null,
    detail: blocked ? '屏蔽 / 地区不可用' : '解锁',
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

async function checkGemini(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://gemini.google.com/', { timeoutMs: 4500 });
  const ok = res.ok && res.text.includes('45631641,null,true');
  const blocked = !res.ok || !ok;
  return {
    id: 'gemini',
    name: 'Gemini',
    category: 'ai',
    status: blocked ? 'blocked' : 'unlocked',
    region: null,
    detail: blocked ? '地区不支持' : '解锁',
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

async function checkNetflix(): Promise<ServiceUnlockItem> {
  const nonOrig = await fetchText('https://www.netflix.com/title/70143836', { timeoutMs: 4500 });
  const regionMatch =
    nonOrig.headers['x-originating-url']?.match(/netflix\.com\/([a-z]{2})-/i)?.[1]?.toUpperCase() ??
    null;
  if (nonOrig.status === 200) {
    return {
      id: 'netflix',
      name: 'Netflix',
      category: 'streaming',
      status: 'unlocked',
      region: regionMatch,
      detail: regionMatch ? `完整解锁 · ${regionMatch}` : '完整解锁',
      latencyMs: nonOrig.latencyMs,
      mode: 'server',
    };
  }
  const orig = await fetchText('https://www.netflix.com/title/80018499', { timeoutMs: 4500 });
  if (orig.status === 200) {
    return {
      id: 'netflix',
      name: 'Netflix',
      category: 'streaming',
      status: 'originals_only',
      region: regionMatch,
      detail: '仅自制剧',
      latencyMs: orig.latencyMs,
      mode: 'server',
    };
  }
  return {
    id: 'netflix',
    name: 'Netflix',
    category: 'streaming',
    status: 'blocked',
    region: null,
    detail: '屏蔽',
    latencyMs: orig.latencyMs,
    mode: 'server',
  };
}

async function checkDisneyPlus(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://www.disneyplus.com/', { timeoutMs: 4500, redirect: 'manual' });
  const loc = res.headers['location'] ?? '';
  const unavailable = res.status === 403 || loc.includes('unavailable') || res.status === 0;
  return {
    id: 'disneyplus',
    name: 'DisneyPlus',
    category: 'streaming',
    status: unavailable ? 'blocked' : 'unlocked',
    region: null,
    detail: unavailable ? '屏蔽' : '解锁',
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

async function checkPrimeVideo(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://www.primevideo.com/', { timeoutMs: 4500 });
  const territory = res.text.match(/"currentTerritory":"([A-Z]{2})"/)?.[1] ?? null;
  const blocked = !res.ok || res.text.includes('isGeoBlocked');
  return {
    id: 'primevideo',
    name: 'PrimeVideo',
    category: 'streaming',
    status: blocked ? 'blocked' : 'unlocked',
    region: territory,
    detail: blocked ? '屏蔽' : territory ? `解锁 · ${territory}` : '解锁',
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

async function checkReddit(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://www.reddit.com/', { timeoutMs: 4500 });
  const blocked = !res.ok || res.status === 403 || res.text.includes('whoa there, pardner');
  return {
    id: 'reddit',
    name: 'Reddit',
    category: 'social',
    status: blocked ? 'blocked' : 'unlocked',
    region: null,
    detail: blocked ? '屏蔽' : '解锁',
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

async function checkTikTok(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://www.tiktok.com/', { timeoutMs: 4500 });
  const region = res.text.match(/"region":"([A-Z]{2})"/)?.[1] ?? null;
  const blocked = !res.ok || !region;
  return {
    id: 'tiktok',
    name: 'TikTok',
    category: 'social',
    status: blocked ? 'blocked' : 'unlocked',
    region,
    detail: blocked ? '屏蔽' : `解锁 · ${region}`,
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

async function checkYouTube(): Promise<ServiceUnlockItem> {
  const res = await fetchText('https://www.youtube.com/premium', { timeoutMs: 4500 });
  const gl = res.text.match(/"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"/)?.[1] ?? null;
  const blocked = !res.ok || res.text.includes('YouTube Premium is not available in your country');
  return {
    id: 'youtube',
    name: 'YouTube',
    category: 'streaming',
    status: blocked ? 'blocked' : 'unlocked',
    region: gl,
    detail: blocked ? '屏蔽' : gl ? `解锁 · ${gl}` : '解锁',
    latencyMs: res.latencyMs,
    mode: 'server',
  };
}

export async function runServerUnlockProbes(): Promise<ServiceUnlockItem[]> {
  return Promise.all([
    checkChatGpt(),
    checkClaude(),
    checkDisneyPlus(),
    checkGemini(),
    checkNetflix(),
    checkPrimeVideo(),
    checkReddit(),
    checkTikTok(),
    checkYouTube(),
  ]);
}
