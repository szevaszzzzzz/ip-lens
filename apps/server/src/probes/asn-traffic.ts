import type { AsnTrafficResult } from '@ip-lens/shared';

export async function fetchAsnTraffic(asn: string, token: string, request = fetch): Promise<AsnTrafficResult> {
  const url = new URL('https://api.cloudflare.com/client/v4/radar/http/summary/BOT_CLASS');
  url.search = new URLSearchParams({ asn, dateRange: '7d', contentType: 'HTML' }).toString();

  try {
    const response = await request(url, {
      headers: { Authorization: `Bearer ${token}` },
      signal: AbortSignal.timeout(4000),
      redirect: 'error',
    });
    if (!response.ok) return { status: 'unavailable' };
    const payload = await response.json() as {
      success?: boolean;
      result?: {
        summary_0?: Record<string, string>;
        meta?: {
          normalization?: string;
          dateRange?: Array<{ startTime: string; endTime: string }>;
        };
      };
    };
    const result = payload.result;
    if (payload.success !== true || result?.meta?.normalization !== 'PERCENTAGE' || !result.summary_0) {
      return { status: 'unavailable' };
    }

    const values = new Map(Object.entries(result.summary_0).map(([key, value]) => [
      key.toLowerCase().replace(/[\s_-]/g, ''),
      typeof value === 'string' && value.trim() ? Number(value) : NaN,
    ]));
    const human = values.get('likelyhuman') ?? values.get('human') ?? NaN;
    const automated = values.get('likelyautomated') ?? values.get('automated') ?? values.get('bot') ?? NaN;
    if (!(human >= 0 && human <= 100 && automated >= 0 && automated <= 100 && Math.abs(human + automated - 100) < 0.1)) {
      return { status: 'unavailable' };
    }

    const range = result.meta.dateRange?.[0];
    return { status: 'ok', human, automated, startTime: range?.startTime ?? null, endTime: range?.endTime ?? null };
  } catch {
    return { status: 'unavailable' };
  }
}
