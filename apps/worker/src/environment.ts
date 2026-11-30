import type { CloudflareEdgeInfo } from '@ip-lens/shared';

export function getCloudflareEdgeInfo(request: Request): CloudflareEdgeInfo | null {
  const { cf } = request as Request & {
    cf?: Omit<CloudflareEdgeInfo, 'source' | 'botScore'> & { botManagement?: { score?: number } };
  };
  if (!cf) return null;
  const score = cf.botManagement?.score;
  return {
    source: 'worker',
    country: cf.country === 'XX' ? null : cf.country ?? null,
    city: cf.city ?? null,
    region: cf.region ?? null,
    colo: cf.colo ?? null,
    asn: cf.asn ?? null,
    asOrganization: cf.asOrganization ?? null,
    httpProtocol: cf.httpProtocol ?? null,
    tlsVersion: cf.tlsVersion ?? null,
    botScore: typeof score === 'number' && Number.isInteger(score) && score >= 1 && score <= 99 ? score : null,
  };
}

export async function readSmallJson(request: Request): Promise<unknown> {
  if (request.headers.get('content-type')?.split(';')[0] !== 'application/json') return null;
  const reader = request.body?.getReader();
  if (!reader) return null;
  const decoder = new TextDecoder();
  let size = 0;
  let body = '';
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return JSON.parse(body + decoder.decode());
      size += value.byteLength;
      if (size > 4096) {
        await reader.cancel();
        return null;
      }
      body += decoder.decode(value, { stream: true });
    }
  } catch {
    return null;
  } finally {
    reader.releaseLock();
  }
}
