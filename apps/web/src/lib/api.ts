import type { ProbeReport, PublicConfig } from '@ip-lens/shared';

export interface RecentReportItem {
  id: string;
  ip: string;
  label: string;
  usageCountry: string;
  asn: string | null;
  isNative: boolean | null;
  purityScore: number;
  createdAt: string;
}

export interface ApiErrorPayload {
  error: string;
  message: string;
  ip?: string;
}

export async function fetchPublicConfig(): Promise<PublicConfig> {
  const res = await fetch('/api/config');
  if (!res.ok) throw new Error('无法加载服务配置');
  return res.json() as Promise<PublicConfig>;
}

export async function fetchProbeReport(ip?: string, refresh = false): Promise<ProbeReport> {
  const params = new URLSearchParams();
  if (ip) params.set('ip', ip);
  if (refresh) params.set('refresh', '1');
  const qs = params.toString();
  const res = await fetch(`/api/probe${qs ? `?${qs}` : ''}`);
  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as Partial<ApiErrorPayload>;
    const e = new Error(err.message ?? `探测失败 (${res.status})`) as Error & {
      code?: string;
      ip?: string;
    };
    e.code = err.error;
    e.ip = err.ip;
    throw e;
  }
  return res.json() as Promise<ProbeReport>;
}

export async function fetchDemoReport(
  profile: 'residential' | 'datacenter' | 'highrisk'
): Promise<ProbeReport> {
  const res = await fetch(`/api/demo/${profile}`);
  if (!res.ok) throw new Error('加载演示数据失败');
  return res.json() as Promise<ProbeReport>;
}

export async function fetchSavedReport(id: string): Promise<ProbeReport> {
  const res = await fetch(`/api/reports/${encodeURIComponent(id)}`);
  if (!res.ok) {
    const err = (await res.json().catch(() => ({}))) as Partial<ApiErrorPayload>;
    throw new Error(err.message ?? '报告不存在');
  }
  return res.json() as Promise<ProbeReport>;
}

export async function fetchRecentReports(): Promise<RecentReportItem[]> {
  const res = await fetch('/api/reports');
  if (!res.ok) return [];
  const data = (await res.json()) as { items?: RecentReportItem[] };
  return data.items ?? [];
}

export function subscribeProbeStream(
  options: { ip?: string; refresh?: boolean },
  handlers: {
    onStage?: (stage: string) => void;
    onComplete: (report: ProbeReport) => void;
    onError: (err: ApiErrorPayload) => void;
  }
): () => void {
  const params = new URLSearchParams();
  if (options.ip) params.set('ip', options.ip);
  if (options.refresh) params.set('refresh', '1');
  const qs = params.toString();
  const es = new EventSource(`/api/probe/stream${qs ? `?${qs}` : ''}`);

  es.addEventListener('stage', (ev) => {
    try {
      const parsed = JSON.parse((ev as MessageEvent).data) as { stage: string };
      handlers.onStage?.(parsed.stage);
    } catch {
      // ignore
    }
  });

  es.addEventListener('complete', (ev) => {
    try {
      const report = JSON.parse((ev as MessageEvent).data) as ProbeReport;
      handlers.onComplete(report);
    } finally {
      es.close();
    }
  });

  es.addEventListener('error', (ev) => {
    const msgEv = ev as MessageEvent;
    if (msgEv.data) {
      try {
        handlers.onError(JSON.parse(msgEv.data) as ApiErrorPayload);
      } catch {
        handlers.onError({ error: 'stream_error', message: '流式探测中断' });
      }
    } else {
      handlers.onError({ error: 'stream_error', message: '探测连接断开，请重试' });
    }
    es.close();
  });

  return () => es.close();
}
