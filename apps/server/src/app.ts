import fs from 'node:fs';
import path from 'node:path';
import Fastify, { type FastifyInstance } from 'fastify';
import cors from '@fastify/cors';
import helmet from '@fastify/helmet';
import rateLimit from '@fastify/rate-limit';
import fastifyStatic from '@fastify/static';
import type { TypeBoxTypeProvider } from '@fastify/type-provider-typebox';
import { Type } from '@sinclair/typebox';
import {
  AgentSubmitSchema,
  ASN_TRAFFIC_CACHE_SECONDS,
  ProbeReportSchema,
  PublicConfigSchema,
  RequestMetaSchema,
  normalizeTrafficAsn,
  type AsnTrafficResult,
  type ProbeReport,
  type PublicConfig,
} from '@ip-lens/shared';
import { config, listConfiguredProviders, MONOREPO_ROOT, watchEnvFile } from './config.ts';
import { AppDatabase, SingleflightCache } from './db/store.ts';
import { clearProviderLayerCache, runFullIpProbe } from './probes/aggregator.ts';
import { fetchAsnTraffic } from './probes/asn-traffic.ts';
import { generateAgentScript } from './probes/agent-script.ts';
import { buildDemoReport, type DemoProfileKey } from './probes/demo.ts';
import { startDnsLeakServer, type DnsLeakServerHandle } from './probes/dns-leak-server.ts';
import { initMaxMind, lookupMaxMind } from './probes/maxmind.ts';
import { runServerUnlockProbes } from './probes/unlock.ts';
import { hasTurnstileToken, verifyTurnstile } from './utils/turnstile.ts';
import {
  extractRequestMeta,
  getIpVersion,
  isPrivateOrReservedIp,
  normalizeIp,
} from './utils/ip.ts';

export interface BuildAppOptions {
  dataDir?: string;
  logger?: boolean;
  enableDnsLeak?: boolean;
}

function inferPublicUrl(req: { protocol: string; headers: Record<string, unknown> }): string {
  if (config.publicUrl) return config.publicUrl;
  const proto = String(req.headers['x-forwarded-proto'] ?? req.protocol ?? 'http').split(',')[0]?.trim();
  const host = String(req.headers['x-forwarded-host'] ?? req.headers['host'] ?? `127.0.0.1:${config.port}`);
  return `${proto}://${host}`;
}

const ProbeQuerySchema = Type.Object({
  ip: Type.Optional(Type.String({ maxLength: 64 })),
  refresh: Type.Optional(
    Type.Union([
      Type.Literal('0'),
      Type.Literal('1'),
      Type.Literal('true'),
      Type.Literal('false'),
    ])
  ),
});

const ErrorResponseSchema = Type.Object({
  error: Type.String(),
  message: Type.String(),
});

const PrivateIpErrorSchema = Type.Object({
  error: Type.String(),
  message: Type.String(),
  ip: Type.String(),
  requestMeta: RequestMetaSchema,
});

export async function buildApp(options: BuildAppOptions = {}): Promise<{
  app: FastifyInstance;
  db: AppDatabase;
  dnsHandle: DnsLeakServerHandle | null;
}> {
  const app = Fastify({
    logger: options.logger ?? true,
    trustProxy: config.trustProxy,
    bodyLimit: 64 * 1024, // 64KB max payload
  });

  await app.register(cors, { origin: true });
  await app.register(helmet, {
    contentSecurityPolicy: false, // Allows WebRTC STUN, vector map tiles & client latency probes
    crossOriginResourcePolicy: false,
    crossOriginEmbedderPolicy: false,
    referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
  });
  await app.register(rateLimit, {
    max: config.rateLimitPerMin,
    timeWindow: '1 minute',
    allowList: ['127.0.0.1', '::1'],
  });

  const db = new AppDatabase(options.dataDir ?? config.dataDir, config.reportMaxItems);
  const reportCacheTtlMs = Math.min(config.cacheTtlRiskMs, config.cacheTtlDnsblMs);
  const probeCache = new SingleflightCache<ProbeReport>(2000, reportCacheTtlMs);
  const asnTrafficCache = new SingleflightCache<AsnTrafficResult>(500);
  const stopEnvWatch = watchEnvFile((providers) => {
    probeCache.clear();
    clearProviderLayerCache();
    app.log.info({ providers }, '.env updated — reloaded API keys and cleared probe cache');
  });
  const mmStatus = await initMaxMind();
  app.log.info(mmStatus, 'MaxMind local MMDB status');

  let dnsHandle: DnsLeakServerHandle | null = null;
  const shouldStartDns = options.enableDnsLeak ?? config.dnsLeak.enabled;
  if (shouldStartDns && config.dnsLeak.domain) {
    try {
      dnsHandle = await startDnsLeakServer({
        port: config.dnsLeak.port,
        baseDomain: config.dnsLeak.domain,
        db,
        logger: app.log,
      });
    } catch (err) {
      app.log.warn({ err }, 'Failed to start optional UDP DNS leak listener');
    }
  }

  // Native Fastify AJV validation + fast-json-stringify serialization via TypeBox
  const server = app.withTypeProvider<TypeBoxTypeProvider>();

  // 1. Health & Public Config
  server.get('/api/health', async () => ({
    status: 'ok',
    uptimeSec: Math.round(process.uptime()),
    cacheSize: probeCache.size(),
    maxmind: mmStatus,
    dnsLeakActive: Boolean(dnsHandle),
  }));

  server.get(
    '/api/config',
    {
      schema: {
        response: {
          200: PublicConfigSchema,
        },
      },
    },
    async (req): Promise<PublicConfig> => ({
      publicUrl: inferPublicUrl(req),
      dnsLeakEnabled: Boolean(dnsHandle && config.dnsLeak.domain),
      dnsLeakDomain: config.dnsLeak.domain || null,
      enableServerSelfUnlock: config.enableServerSelfUnlock,
      echoEndpoints: config.echo,
      configuredProviders: listConfiguredProviders(),
      turnstileSiteKey: config.turnstile?.siteKey,
    })
  );

  server.get('/api/asn-traffic', { schema: { querystring: Type.Object({ asn: Type.String({ maxLength: 12 }) }) } }, async (req, reply) => {
    const asn = normalizeTrafficAsn(req.query.asn);
    if (!asn) return reply.code(400).send({ status: 'unavailable' });
    if (!config.radarApiToken) return { status: 'unconfigured' };
    const { value, hit } = await asnTrafficCache.getOrSet(asn, ASN_TRAFFIC_CACHE_SECONDS * 1000, () => fetchAsnTraffic(asn, config.radarApiToken));
    if (!hit && value.status !== 'ok') asnTrafficCache.set(asn, value, 60_000);
    return value;
  });

  // 2. Fast IP Echo (Dual-stack & Multi-route exit probe endpoint)
  server.get('/api/echo', async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    const meta = extractRequestMeta(req, config.trustProxy);
    return {
      ip: meta.clientIp,
      version: getIpVersion(meta.clientIp),
      isPrivate: isPrivateOrReservedIp(meta.clientIp),
      requestMeta: meta,
      timestamp: new Date().toISOString(),
    };
  });

  server.post('/api/environment/turnstile', { bodyLimit: 4096 }, async (req, reply) => {
    reply.header('Cache-Control', 'no-store');
    if (!hasTurnstileToken(req.body)) return reply.code(400).send({ status: 'failed' });
    const result = await verifyTurnstile(req.body.token, config.turnstile);
    return reply.code(result.status === 'unavailable' ? 503 : 200).send(result);
  });

  // 3. Built-in Demo Profiles (serialized natively via fast-json-stringify)
  server.get(
    '/api/demo/:profile',
    {
      schema: {
        params: Type.Object({
          profile: Type.Union([
            Type.Literal('residential'),
            Type.Literal('datacenter'),
            Type.Literal('highrisk'),
          ]),
        }),
        response: {
          200: ProbeReportSchema,
        },
      },
    },
    async (req) => {
      return buildDemoReport(req.params.profile as DemoProfileKey);
    }
  );

  // 4. Core IP Quality Probe (JSON)
  server.get(
    '/api/probe',
    {
      schema: {
        querystring: ProbeQuerySchema,
        response: {
          200: ProbeReportSchema,
          400: ErrorResponseSchema,
          422: PrivateIpErrorSchema,
        },
      },
    },
    async (req, reply) => {
      const meta = extractRequestMeta(req, config.trustProxy);
      const rawQueryIp = req.query.ip?.trim();
      const isSearch = Boolean(rawQueryIp);
      const targetIp = normalizeIp(rawQueryIp ?? meta.clientIp);

      if (getIpVersion(targetIp) === 0) {
        return reply.code(400).send({ error: 'invalid_ip', message: '无效的 IPv4 或 IPv6 地址' });
      }
      if (isPrivateOrReservedIp(targetIp)) {
        return reply.code(422).send({
          error: 'private_ip',
          message: `检测到内网/保留地址 (${targetIp})，请手动输入公网 IP 查询或点击演示模式预览。`,
          ip: targetIp,
          requestMeta: meta,
        });
      }

      const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
      const cacheKey = `probe:${targetIp}`;

      if (forceRefresh) {
        const fresh = await runFullIpProbe(targetIp, {
          sourceMode: isSearch ? 'search' : 'web',
          forceRefresh: true,
          requestMeta: isSearch ? undefined : meta,
        });
        probeCache.set(cacheKey, fresh, reportCacheTtlMs);
        return fresh;
      }

      const { value, hit } = await probeCache.getOrSet(cacheKey, reportCacheTtlMs, () =>
        runFullIpProbe(targetIp, {
          sourceMode: isSearch ? 'search' : 'web',
          requestMeta: isSearch ? undefined : meta,
        })
      );

      return {
        ...value,
        cached: hit,
        sourceMode: isSearch ? ('search' as const) : ('web' as const),
        requestMeta: isSearch ? undefined : meta,
      };
    }
  );

  // 5. SSE Progressive Streaming Probe
  server.get(
    '/api/probe/stream',
    {
      schema: {
        querystring: ProbeQuerySchema,
      },
    },
    async (req, reply) => {
      const meta = extractRequestMeta(req, config.trustProxy);
      const rawQueryIp = req.query.ip?.trim();
      const isSearch = Boolean(rawQueryIp);
      const targetIp = normalizeIp(rawQueryIp ?? meta.clientIp);

      reply.raw.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      reply.raw.setHeader('Cache-Control', 'no-cache, no-transform');
      reply.raw.setHeader('Connection', 'keep-alive');
      reply.raw.flushHeaders?.();

      const sendEvent = (event: string, data: unknown) => {
        if (!reply.raw.writableEnded) {
          reply.raw.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
        }
      };

      if (getIpVersion(targetIp) === 0) {
        sendEvent('error', { error: 'invalid_ip', message: '无效的 IP 地址' });
        reply.raw.end();
        return reply;
      }

      if (isPrivateOrReservedIp(targetIp)) {
        sendEvent('error', {
          error: 'private_ip',
          message: `检测到内网/保留地址 (${targetIp})，请在搜索框输入公网 IP 或切换演示模式。`,
          ip: targetIp,
          requestMeta: meta,
        });
        reply.raw.end();
        return reply;
      }

      const forceRefresh = req.query.refresh === '1' || req.query.refresh === 'true';
      const cacheKey = `probe:${targetIp}`;
      const cached = !forceRefresh ? probeCache.get(cacheKey) : undefined;
      if (cached) {
        sendEvent('complete', {
          ...cached,
          cached: true,
          sourceMode: isSearch ? 'search' : 'web',
          requestMeta: isSearch ? undefined : meta,
        });
        reply.raw.end();
        return reply;
      }

      sendEvent('start', { ip: targetIp, requestMeta: isSearch ? undefined : meta });

      try {
        const report = await runFullIpProbe(targetIp, {
          sourceMode: isSearch ? 'search' : 'web',
          forceRefresh,
          requestMeta: isSearch ? undefined : meta,
          callbacks: {
            onStage: (stage, payload) => {
              if (stage !== 'complete') {
                sendEvent('stage', { stage, payload });
              }
            },
          },
        });
        probeCache.set(cacheKey, report, reportCacheTtlMs);
        sendEvent('complete', report);
      } catch (err) {
        sendEvent('error', { error: 'probe_failed', message: (err as Error).message });
      } finally {
        reply.raw.end();
      }
      return reply;
    }
  );

  // 6. Optional Server Self-Unlock Endpoint
  server.post('/api/unlock/self', async (_req, reply) => {
    if (!config.enableServerSelfUnlock) {
      return reply.code(403).send({
        error: 'disabled',
        message: '服务端主动解锁探测已关闭（公网部署请使用 VPS 一键探针上报）。',
      });
    }
    const unlocks = await runServerUnlockProbes();
    return { unlocks };
  });

  // 7. VPS Agent Script Download
  server.get('/agent.sh', async (req, reply) => {
    const baseUrl = inferPublicUrl(req);
    reply.header('Content-Type', 'text/plain; charset=utf-8');
    reply.header('Cache-Control', 'no-cache');
    return generateAgentScript(baseUrl);
  });

  // 8. VPS Report Upload & Retrieval (SQLite persisted)
  server.post(
    '/api/reports',
    {
      schema: {
        body: AgentSubmitSchema,
      },
    },
    async (req, reply) => {
      const meta = extractRequestMeta(req, config.trustProxy);
      const targetIp = normalizeIp(req.body.ip ?? meta.clientIp);

      if (getIpVersion(targetIp) === 0 || isPrivateOrReservedIp(targetIp)) {
        return reply.code(400).send({
          error: 'invalid_ip',
          message: `无法为内网或无效 IP (${targetIp}) 生成公开报告`,
        });
      }

      const baseReport = await runFullIpProbe(targetIp, {
        sourceMode: 'agent',
        unlocks: req.body.unlocks ?? [],
      });

      const saved = db.saveReport({
        ...baseReport,
        label: req.body.label ?? '',
        mail: req.body.mail,
      });

      const baseUrl = inferPublicUrl(req);
      return reply.code(201).send({
        id: saved.id,
        url: `${baseUrl}/r/${saved.id}`,
        report: saved,
      });
    }
  );

  server.get('/api/reports', async () => {
    return { items: db.listRecentReports(15) };
  });

  server.get(
    '/api/reports/:id',
    {
      schema: {
        params: Type.Object({
          id: Type.String({ pattern: '^[a-fA-F0-9]{8,16}$' }),
        }),
        response: {
          200: ProbeReportSchema,
          404: ErrorResponseSchema,
        },
      },
    },
    async (req, reply) => {
      const report = db.getReport(req.params.id);
      if (!report) {
        return reply.code(404).send({ error: 'not_found', message: '报告不存在或已过期清理' });
      }
      return report;
    }
  );

  // 9. DNS Leak Token Result Lookup
  server.get(
    '/api/dns-leak/:token',
    {
      schema: {
        params: Type.Object({
          token: Type.String({ pattern: '^[a-zA-Z0-9-]{6,40}$' }),
        }),
      },
    },
    async (req) => {
      const hits = db.getDnsLeakHits(req.params.token);
      const enriched = hits.map((h) => {
        const mm = lookupMaxMind(h.resolverIp);
        return {
          ...h,
          countryCode: mm.countryCode,
          country: mm.country,
          asn: mm.asn,
          org: mm.org,
        };
      });
      return {
        enabled: Boolean(dnsHandle),
        token: req.params.token,
        resolvers: enriched,
      };
    }
  );

  // 10. Static SPA Hosting (Vite dist/)
  const webDistDir = path.join(MONOREPO_ROOT, 'apps/web/dist');
  if (fs.existsSync(webDistDir)) {
    await app.register(fastifyStatic, {
      root: webDistDir,
      prefix: '/',
    });

    app.setNotFoundHandler((req, reply) => {
      if (req.url.startsWith('/api/')) {
        return reply.code(404).send({ error: 'not_found', message: 'API route not found' });
      }
      return reply.sendFile('index.html');
    });
  }

  app.addHook('onClose', async () => {
    stopEnvWatch();
    if (dnsHandle) await dnsHandle.close();
    db.close();
  });

  return { app, db, dnsHandle };
}
