export interface TimedJsonResult<T = unknown> {
  ok: boolean;
  status: number;
  latencyMs: number;
  data: T | null;
  error: string | null;
}

export async function fetchJson<T = unknown>(
  url: string,
  options: {
    timeoutMs?: number;
    headers?: Record<string, string>;
    method?: string;
    body?: string;
  } = {}
): Promise<TimedJsonResult<T>> {
  const { timeoutMs = 3500, headers = {}, method = 'GET', body } = options;
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method,
      headers: {
        'User-Agent': 'IP-Lens/1.0 (+https://ip-lens.local)',
        Accept: 'application/json',
        ...headers,
      },
      body,
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Date.now() - start;
    if (!res.ok) {
      return { ok: false, status: res.status, latencyMs, data: null, error: `HTTP ${res.status}` };
    }
    const data = (await res.json()) as T;
    return { ok: true, status: res.status, latencyMs, data, error: null };
  } catch (err) {
    const e = err as Error;
    return {
      ok: false,
      status: 0,
      latencyMs: Date.now() - start,
      data: null,
      error: e?.name === 'TimeoutError' || e?.name === 'AbortError' ? 'timeout' : (e?.message ?? 'network_error'),
    };
  }
}

export interface TimedTextResult {
  ok: boolean;
  status: number;
  url: string;
  headers: Record<string, string>;
  latencyMs: number;
  text: string;
  error: string | null;
}

export async function fetchText(
  url: string,
  options: {
    timeoutMs?: number;
    headers?: Record<string, string>;
    redirect?: 'follow' | 'manual' | 'error';
  } = {}
): Promise<TimedTextResult> {
  const { timeoutMs = 4500, headers = {}, redirect = 'follow' } = options;
  const start = Date.now();
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect,
      headers: {
        'User-Agent':
          'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36',
        'Accept-Language': 'en-US,en;q=0.9',
        ...headers,
      },
      signal: AbortSignal.timeout(timeoutMs),
    });
    const latencyMs = Date.now() - start;
    const text = await res.text();
    return {
      ok: res.ok,
      status: res.status,
      url: res.url,
      headers: Object.fromEntries(res.headers.entries()),
      latencyMs,
      text,
      error: null,
    };
  } catch (err) {
    const e = err as Error;
    return {
      ok: false,
      status: 0,
      url,
      headers: {},
      latencyMs: Date.now() - start,
      text: '',
      error: e?.name === 'TimeoutError' || e?.name === 'AbortError' ? 'timeout' : (e?.message ?? 'network_error'),
    };
  }
}
