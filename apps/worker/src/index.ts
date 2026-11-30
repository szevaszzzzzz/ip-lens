import { ASN_TRAFFIC_CACHE_SECONDS, normalizeTrafficAsn, type AgentSubmitPayload, type ProbeReport, type PublicConfig } from '@ip-lens/shared';
import { generateAgentScript } from '../../server/src/probes/agent-script.ts';
import { fetchAsnTraffic } from '../../server/src/probes/asn-traffic.ts';
import { buildDemoReport, type DemoProfileKey } from '../../server/src/probes/demo.ts';
import { getTurnstileConfig, hasTurnstileToken, verifyTurnstile } from '../../server/src/utils/turnstile.ts';
import { getCloudflareEdgeInfo, readSmallJson } from './environment.ts';
import { cachedLayer, runWorkerIpProbe } from './probe.ts';
import type { D1Database, WorkerEnv, WorkerExecutionContext } from './types.ts';
import {
  extractRequestMeta,
  getIpVersion,
  isPrivateOrReservedIp,
  normalizeIp,
  randomHexId,
} from './utils.ts';

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
};

function jsonResponse(data: unknown, status = 200, headers?: Record<string, string>): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      ...CORS_HEADERS,
      ...headers,
    },
  });
}

function listConfiguredProviders(env: WorkerEnv): string[] {
  const list = ['RDAP', 'DNSBL (DoH)', 'ipwho.is', 'ipapi', 'IPinfo'];
  if (env.ABUSEIPDB_API_KEY) list.push('AbuseIPDB');
  if (env.IP2LOCATION_API_KEY) list.push('IP2Location');
  if (env.IPDATA_API_KEY) list.push('ipdata');
  if (env.IPREGISTRY_API_KEY) list.push('Ipregistry');
  if (env.DBIP_API_KEY) list.push('DB-IP');
  if (env.SCAMALYTICS_API_KEY && env.SCAMALYTICS_USER) list.push('Scamalytics');
  return list;
}

function inferPublicUrl(request: Request, env: WorkerEnv): string {
  if (env.PUBLIC_URL) return env.PUBLIC_URL.replace(/\/+$/, '');
  const u = new URL(request.url);
  return u.origin;
}

async function saveReportD1(
  db: D1Database,
  report: ProbeReport,
  maxItems: number
): Promise<ProbeReport> {
  const id =
    report.id && /^[a-f0-9]{8,16}$/i.test(report.id) ? report.id : randomHexId(5);
  const saved: ProbeReport = {
    ...report,
    id,
    createdAt: report.createdAt || new Date().toISOString(),
  };
  await db
    .prepare(
      `INSERT OR REPLACE INTO reports
       (id, ip, label, usage_country, asn, is_native, purity_score, payload, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      id,
      saved.basic.ip,
      saved.label ?? '',
      saved.basic.usageCountry,
      saved.basic.asn,
      saved.basic.isNative === null ? null : saved.basic.isNative ? 1 : 0,
      saved.purity.purityScore,
      JSON.stringify(saved),
      saved.createdAt
    )
    .run();

  const countRow = await db.prepare('SELECT COUNT(*) as cnt FROM reports').first<{ cnt: number }>();
  if (countRow && countRow.cnt > maxItems) {
    const excess = countRow.cnt - maxItems;
    await db
      .prepare(
        `DELETE FROM reports WHERE id IN (
           SELECT id FROM reports ORDER BY created_at ASC LIMIT ?
         )`
      )
      .bind(excess)
      .run();
  }
  return saved;
}

async function handleApi(
  request: Request,
  url: URL,
  env: WorkerEnv,
  ctx: WorkerExecutionContext
): Promise<Response> {
  const { pathname } = url;

  if (request.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  // 1. Health
  if (pathname === '/api/health' && request.method === 'GET') {
    return jsonResponse({
      status: 'ok',
      runtime: 'cloudflare-workers',
      d1Connected: Boolean(env.DB),
      dnsLeakActive: false,
      configuredProviders: listConfiguredProviders(env),
    });
  }

  // 2. Public Config
  if (pathname === '/api/config' && request.method === 'GET') {
    const cfg: PublicConfig = {
      publicUrl: inferPublicUrl(request, env),
      dnsLeakEnabled: false,
      dnsLeakDomain: null,
      enableServerSelfUnlock: false,
      echoEndpoints: {
        ipv4: env.ECHO_IPV4_URL || null,
        ipv6: env.ECHO_IPV6_URL || null,
        cn: env.ECHO_CN_URL || null,
        cf: env.ECHO_CF_URL || null,
      },
      configuredProviders: listConfiguredProviders(env),
      turnstileSiteKey: getTurnstileConfig(env.TURNSTILE_SITE_KEY, env.TURNSTILE_SECRET, env.TURNSTILE_HOSTNAMES)?.siteKey,
    };
    return jsonResponse(cfg);
  }

  if (pathname === '/api/asn-traffic' && request.method === 'GET') {
    const asn = normalizeTrafficAsn(url.searchParams.get('asn') ?? '');
    if (!asn) return jsonResponse({ status: 'unavailable' }, 400);
    const token = env.CLOUDFLARE_RADAR_API_TOKEN?.trim();
    if (!token) return jsonResponse({ status: 'unconfigured' });
    const { value } = await cachedLayer(`radar/asn-traffic/v1/${asn}`,
      (result) => result.status === 'ok' ? ASN_TRAFFIC_CACHE_SECONDS : 60,
      false, ctx, () => fetchAsnTraffic(asn, token));
    return jsonResponse(value);
  }

  // 3. Fast Echo
  if (pathname === '/api/echo' && request.method === 'GET') {
    const meta = extractRequestMeta(request);
    return jsonResponse({
      ip: meta.clientIp,
      version: getIpVersion(meta.clientIp),
      isPrivate: isPrivateOrReservedIp(meta.clientIp),
      requestMeta: meta,
      cloudflare: getCloudflareEdgeInfo(request),
      timestamp: new Date().toISOString(),
    }, 200, { 'Cache-Control': 'no-store' });
  }

  if (pathname === '/api/environment/turnstile' && request.method === 'POST') {
    const headers = { 'Cache-Control': 'no-store' };
    const body = await readSmallJson(request);
    if (!hasTurnstileToken(body)) return jsonResponse({ status: 'failed' }, 400, headers);
    const config = getTurnstileConfig(env.TURNSTILE_SITE_KEY, env.TURNSTILE_SECRET, env.TURNSTILE_HOSTNAMES);
    const result = await verifyTurnstile(body.token, config);
    return jsonResponse(result, result.status === 'unavailable' ? 503 : 200, headers);
  }

  // 4. Demo Profiles
  const demoMatch = pathname.match(/^\/api\/demo\/(residential|datacenter|highrisk)$/);
  if (demoMatch && request.method === 'GET') {
    return jsonResponse(buildDemoReport(demoMatch[1] as DemoProfileKey));
  }

  // 5. Core Probe JSON
  if (pathname === '/api/probe' && request.method === 'GET') {
    const meta = extractRequestMeta(request);
    const rawQueryIp = url.searchParams.get('ip')?.trim() ?? '';
    const isSearch = Boolean(rawQueryIp);
    const targetIp = normalizeIp(rawQueryIp || meta.clientIp);

    if (getIpVersion(targetIp) === 0) {
      return jsonResponse({ error: 'invalid_ip', message: '无效的 IPv4 或 IPv6 地址' }, 400);
    }
    if (isPrivateOrReservedIp(targetIp)) {
      return jsonResponse(
        {
          error: 'private_ip',
          message: `检测到内网/保留地址 (${targetIp})，请手动输入公网 IP 查询或点击演示模式预览。`,
          ip: targetIp,
          requestMeta: meta,
        },
        422
      );
    }

    const refreshParam = url.searchParams.get('refresh');
    const forceRefresh = refreshParam === '1' || refreshParam === 'true';
    const report = await runWorkerIpProbe(targetIp, env, ctx, {
      sourceMode: isSearch ? 'search' : 'web',
      forceRefresh,
      requestMeta: isSearch ? undefined : meta,
    });
    return jsonResponse(report);
  }

  // 6. SSE Progressive Probe Stream
  if (pathname === '/api/probe/stream' && request.method === 'GET') {
    const meta = extractRequestMeta(request);
    const rawQueryIp = url.searchParams.get('ip')?.trim() ?? '';
    const isSearch = Boolean(rawQueryIp);
    const targetIp = normalizeIp(rawQueryIp || meta.clientIp);
    const refreshParam = url.searchParams.get('refresh');
    const forceRefresh = refreshParam === '1' || refreshParam === 'true';

    const { readable, writable } = new TransformStream<Uint8Array, Uint8Array>();
    const writer = writable.getWriter();
    const encoder = new TextEncoder();
    const sendEvent = async (event: string, data: unknown) => {
      await writer.write(encoder.encode(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`));
    };

    ctx.waitUntil(
      (async () => {
        try {
          if (getIpVersion(targetIp) === 0) {
            await sendEvent('error', { error: 'invalid_ip', message: '无效的 IP 地址' });
            return;
          }
          if (isPrivateOrReservedIp(targetIp)) {
            await sendEvent('error', {
              error: 'private_ip',
              message: `检测到内网/保留地址 (${targetIp})，请在搜索框输入公网 IP 或切换演示模式。`,
              ip: targetIp,
              requestMeta: meta,
            });
            return;
          }

          await sendEvent('start', { ip: targetIp, requestMeta: isSearch ? undefined : meta });
          const report = await runWorkerIpProbe(targetIp, env, ctx, {
            sourceMode: isSearch ? 'search' : 'web',
            forceRefresh,
            requestMeta: isSearch ? undefined : meta,
            onStage: (stage, payload) => {
              void sendEvent('stage', { stage, payload }).catch(() => undefined);
            },
          });
          await sendEvent('complete', report);
        } catch (err) {
          console.error(
            JSON.stringify({
              message: 'sse probe failed',
              error: err instanceof Error ? err.message : String(err),
            })
          );
          await sendEvent('error', {
            error: 'probe_failed',
            message: err instanceof Error ? err.message : 'Probe failed',
          });
        } finally {
          await writer.close().catch(() => undefined);
        }
      })()
    );

    return new Response(readable, {
      status: 200,
      headers: {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache, no-transform',
        ...CORS_HEADERS,
      },
    });
  }

  // 7. VPS Agent Script
  if (pathname === '/agent.sh' && request.method === 'GET') {
    const baseUrl = inferPublicUrl(request, env);
    return new Response(generateAgentScript(baseUrl), {
      status: 200,
      headers: {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-cache',
      },
    });
  }

  // 8. Reports Archive (D1)
  if (pathname === '/api/reports' && request.method === 'GET') {
    if (!env.DB) return jsonResponse({ items: [] });
    const rows = await env.DB.prepare(
      `SELECT id, ip, label, usage_country, asn, is_native, purity_score, created_at
       FROM reports ORDER BY created_at DESC LIMIT 15`
    ).all<{
      id: string;
      ip: string;
      label: string;
      usage_country: string;
      asn: string | null;
      is_native: number | null;
      purity_score: number;
      created_at: string;
    }>();
    return jsonResponse({
      items: (rows.results ?? []).map((r) => ({
        id: r.id,
        ip: r.ip,
        label: r.label,
        usageCountry: r.usage_country,
        asn: r.asn,
        isNative: r.is_native === null ? null : r.is_native === 1,
        purityScore: r.purity_score,
        createdAt: r.created_at,
      })),
    });
  }

  if (pathname === '/api/reports' && request.method === 'POST') {
    if (!env.DB) {
      return jsonResponse({ error: 'db_unconfigured', message: 'D1 database binding not configured' }, 503);
    }
    const contentLength = Number(request.headers.get('content-length') ?? '0');
    if (contentLength > 64 * 1024) {
      return jsonResponse({ error: 'payload_too_large', message: 'Payload exceeds 64KB limit' }, 413);
    }
    const body = (await request.json().catch(() => null)) as AgentSubmitPayload | null;
    if (!body || typeof body !== 'object') {
      return jsonResponse({ error: 'invalid_json', message: 'Invalid JSON payload' }, 400);
    }

    const meta = extractRequestMeta(request);
    const targetIp = normalizeIp(body.ip ?? meta.clientIp);
    if (getIpVersion(targetIp) === 0 || isPrivateOrReservedIp(targetIp)) {
      return jsonResponse(
        { error: 'invalid_ip', message: `无法为内网或无效 IP (${targetIp}) 生成公开报告` },
        400
      );
    }

    const baseReport = await runWorkerIpProbe(targetIp, env, ctx, {
      sourceMode: 'agent',
      unlocks: Array.isArray(body.unlocks) ? body.unlocks.slice(0, 30) : [],
    });

    const maxItems = Number.parseInt(env.REPORT_MAX_ITEMS ?? '2000', 10) || 2000;
    const saved = await saveReportD1(
      env.DB,
      {
        ...baseReport,
        label: typeof body.label === 'string' ? body.label.slice(0, 80) : '',
        mail: Array.isArray(body.mail) ? body.mail.slice(0, 20) : undefined,
      },
      maxItems
    );

    const baseUrl = inferPublicUrl(request, env);
    return jsonResponse({ id: saved.id, url: `${baseUrl}/r/${saved.id}`, report: saved }, 201);
  }

  const reportMatch = pathname.match(/^\/api\/reports\/([a-fA-F0-9]{8,16})$/);
  if (reportMatch && request.method === 'GET') {
    if (!env.DB) return jsonResponse({ error: 'not_found', message: '报告不存在' }, 404);
    const row = await env.DB.prepare('SELECT payload FROM reports WHERE id = ?')
      .bind(reportMatch[1])
      .first<{ payload: string }>();
    if (!row) return jsonResponse({ error: 'not_found', message: '报告不存在或已过期清理' }, 404);
    return new Response(row.payload, {
      status: 200,
      headers: { 'Content-Type': 'application/json; charset=utf-8', ...CORS_HEADERS },
    });
  }

  // 9. DNS Leak placeholder (UDP:53 unsupported on Workers)
  const dnsMatch = pathname.match(/^\/api\/dns-leak\/([a-zA-Z0-9-]{6,40})$/);
  if (dnsMatch && request.method === 'GET') {
    return jsonResponse({ enabled: false, token: dnsMatch[1], resolvers: [] });
  }

  return jsonResponse({ error: 'not_found', message: 'API route not found' }, 404);
}

export default {
  async fetch(
    request: Request,
    env: WorkerEnv,
    ctx: WorkerExecutionContext
  ): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/api/') || url.pathname === '/agent.sh') {
      try {
        return await handleApi(request, url, env, ctx);
      } catch (err) {
        console.error(
          JSON.stringify({
            message: 'worker api error',
            path: url.pathname,
            error: err instanceof Error ? err.message : String(err),
          })
        );
        return jsonResponse({ error: 'internal_error', message: 'Internal server error' }, 500);
      }
    }

    if (env.ASSETS) {
      return env.ASSETS.fetch(request);
    }

    return jsonResponse({ error: 'not_found', message: 'Not found' }, 404);
  },
};
