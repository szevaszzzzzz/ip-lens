import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { describe, it, before, after } from 'node:test';
import {
  AI_SUMMARY_PAGES,
  assessAiEnvironment,
  buildDeveloperVerdict,
  canonicalIp,
  classifyIspCategory,
  computePuritySummary,
  countryName,
  evaluateAiStability,
  getAiDetectedRegion,
  normalizeTrafficAsn,
  parseAiTraceRegion,
  parseCloudflareTrace,
  parseGeminiPageRegion,
  TURNSTILE_ACTION,
} from '@ip-lens/shared';
import { buildApp } from '../src/app.ts';
import { config } from '../src/config.ts';
import { fetchAsnTraffic } from '../src/probes/asn-traffic.ts';
import { classifyDnsblAnswers, IPV4_RBL_LIST } from '../src/probes/dnsbl.ts';
import { resolveRiskFlagsWithConsensus } from '../src/probes/providers.ts';
import { normalizeCountryToken } from '../src/probes/rdap.ts';
import { isPrivateOrReservedIp, normalizeIp } from '../src/utils/ip.ts';
import { getTurnstileConfig, verifyTurnstile } from '../src/utils/turnstile.ts';
import worker from '../../worker/src/index.ts';

describe('IP-Lens Server & Scoring Suite', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ip-lens-test-'));
  let app: Awaited<ReturnType<typeof buildApp>>['app'];

  before(async () => {
    const built = await buildApp({ dataDir: tmpDir, logger: false, enableDnsLeak: false });
    app = built.app;
  });

  after(async () => {
    await app.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('validates IP normalization and SSRF private IP guards', () => {
    assert.equal(normalizeIp('::ffff:192.168.1.5'), '192.168.1.5');
    assert.equal(isPrivateOrReservedIp('127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('10.20.30.40'), true);
    assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('::1'), true);
    assert.equal(isPrivateOrReservedIp('1.1.1.1'), false);
    assert.equal(isPrivateOrReservedIp('2606:4700:4700::1111'), false);
  });

  it('uses the ASN and seven-day HTML filter and reads Radar percentages', async () => {
    assert.equal(normalizeTrafficAsn('as396982'), '396982');
    assert.equal(normalizeTrafficAsn('AS4294967296'), null);
    assert.equal(normalizeTrafficAsn('396982,13335'), null);
    const meta = { normalization: 'PERCENTAGE', dateRange: [{ startTime: '2026-11-22T00:00:00Z', endTime: '2026-11-29T00:00:00Z' }] };
    const request = async (input: RequestInfo | URL, init?: RequestInit) => {
      assert.equal(String(input), 'https://api.cloudflare.com/client/v4/radar/http/summary/BOT_CLASS?asn=396982&dateRange=7d&contentType=HTML');
      assert.equal(new Headers(init?.headers).get('Authorization'), 'Bearer test-radar-token');
      return Response.json({
        success: true,
        result: { meta, summary_0: { 'Likely human': '2.2', 'Likely automated': '97.8' } },
      });
    };
    assert.deepEqual(await fetchAsnTraffic('396982', 'test-radar-token', request), {
      status: 'ok', human: 2.2, automated: 97.8, ...meta.dateRange[0],
    });
    assert.deepEqual(await fetchAsnTraffic('396982', 'test-radar-token', async () => Response.json({
      success: true, result: { meta, summary_0: { human: '', bot: '100' } },
    })), { status: 'unavailable' });
  });

  it('reports Radar as unconfigured and rejects malformed ASNs on both runtimes', async (t) => {
    const previous = config.radarApiToken;
    config.radarApiToken = '';
    t.after(() => { config.radarApiToken = previous; });
    const ctx = { waitUntil() {}, passThroughOnException() {} };
    const route = '/api/asn-traffic?asn=AS396982';
    assert.deepEqual((await app.inject(route)).json(), { status: 'unconfigured' });
    assert.deepEqual(await (await worker.fetch(new Request(`https://ip.example${route}`), {}, ctx)).json(), { status: 'unconfigured' });
    const invalid = '/api/asn-traffic?asn=1,2';
    assert.equal((await app.inject(invalid)).statusCode, 400);
    assert.equal((await worker.fetch(new Request(`https://ip.example${invalid}`), {}, ctx)).status, 400);
  });

  it('applies stronger Claude weights and keeps fonts, Emoji and UTC+8 alone out of the score', () => {
    const sample = { timezone: 'Asia/Shanghai', locale: 'en-US', languages: ['en-US', 'en'], fonts: ['PingFang SC'], offsetMinutes: 480, emojiPlatform: 'apple' as const };
    const result = assessAiEnvironment(sample);
    assert.deepEqual(result.scores, { claude: 58, chatgpt: 33, gemini: 24 });
    assert.deepEqual(result.points.emoji, [0, 0, 0]);
    assert.deepEqual(assessAiEnvironment({ ...sample, timezone: 'Asia/Singapore' }).scores, { claude: 0, chatgpt: 0, gemini: 0 });
    const full = assessAiEnvironment({ ...sample, locale: 'zh-CN', languages: ['zh-Hans-CN'] });
    assert.deepEqual(full.scores, { claude: 100, chatgpt: 59, gemini: 42 });
  });

  it('uses the ChatGPT web exit in the three-product page summary', () => {
    const assessment = evaluateAiStability({
      basic: { usageCountryCode: 'US' },
      geoCompare: [],
      riskFlags: { proxy: false, vpn: false },
      clientUnlocks: [{ id: 'chatgpt', name: 'ChatGPT', region: 'CN', status: 'reachable', category: 'ai', detail: null, latencyMs: 123, mode: 'client_latency' }],
    }, AI_SUMMARY_PAGES);
    assert.deepEqual(assessment.services.map((service) => service.id), ['claude', 'chatgpt', 'gemini']);
    assert.equal(assessment.services[1]?.reasonCode, 'unsupported_region');
  });

  it('reads trace only for the requested host and canonicalizes split-route IPs', () => {
    const trace = 'h=claude.ai\r\nip=2606:4700:0000:0::1111\r\nloc=JP\r\ncolo=NRT\r\nhttp=http/2\r\ntls=TLSv1.3\r\n';
    assert.deepEqual(parseCloudflareTrace(trace, 'claude.ai'), {
      ip: '2606:4700::1111', country: 'JP', colo: 'NRT', httpProtocol: 'http/2', tlsVersion: 'TLSv1.3',
    });
    assert.equal(parseCloudflareTrace(trace, 'claude.com'), null);
    assert.equal(parseCloudflareTrace('<html>IP-Lens</html>', 'claude.ai'), null);
    assert.equal(canonicalIp('::ffff:808:808'), '8.8.8.8');
    assert.equal(canonicalIp('2606:::1'), null);
  });

  it('uses Workers runtime metadata for Cloudflare Bot Score and preserves the unscored state', async () => {
    const ctx = { waitUntil() {}, passThroughOnException() {} };
    const request = new Request('https://ip.example/api/echo', {
      headers: { 'cf-connecting-ip': '1.1.1.1', 'x-bot-score': '5', 'cf-ipcountry': 'DE' },
    });
    const first = await worker.fetch(request, {}, ctx);
    assert.equal(first.headers.get('cache-control'), 'no-store');
    assert.equal((await first.json()).cloudflare, null);
    for (const score of [0, 1, 99]) {
      Object.assign(request, {
        cf: { country: 'JP', colo: 'NRT', asn: 15169, httpProtocol: 'HTTP/3', tlsVersion: 'TLSv1.3', botManagement: { score } },
      });
      const { cloudflare } = await (await worker.fetch(request, {}, ctx)).json();
      assert.equal(cloudflare.botScore, score || null);
      assert.equal(cloudflare.country, 'JP');
      assert.equal(cloudflare.colo, 'NRT');
      assert.equal(cloudflare.source, 'worker');
    }
  });

  it('checks Turnstile action and hostname and distinguishes replay from service failure', async () => {
    const settings = getTurnstileConfig('public-test-key', 'test-secret', 'IP.Example, www.ip.example');
    const success = { success: true, action: TURNSTILE_ACTION, hostname: 'ip.example' };
    const stub = (payload: unknown, status = 200): typeof fetch => async (url, init) => {
      assert.equal(url, 'https://challenges.cloudflare.com/turnstile/v0/siteverify');
      assert.equal(init?.method, 'POST');
      assert.equal((init?.body as URLSearchParams).get('response'), 'sample-token');
      assert.equal((init?.body as URLSearchParams).get('secret'), 'test-secret');
      assert.equal((init?.body as URLSearchParams).has('remoteip'), false);
      assert.ok(init?.signal);
      return Response.json(payload, { status });
    };
    const verify = (payload: unknown, status?: number) => verifyTurnstile('sample-token', settings, stub(payload, status));
    assert.deepEqual(await verify(success), { status: 'passed' });
    assert.deepEqual(await verify({ ...success, hostname: 'other.example' }), { status: 'failed' });
    assert.deepEqual(await verify({ ...success, action: 'login' }), { status: 'failed' });
    assert.deepEqual(await verify({ success: true, hostname: 'example.com' }), { status: 'failed' });
    assert.deepEqual(await verify({ success: false, 'error-codes': ['timeout-or-duplicate'] }), { status: 'failed' });
    assert.deepEqual(await verify({ success: false, 'error-codes': ['internal-error'] }), { status: 'unavailable' });
    assert.deepEqual(await verify({}, 502), { status: 'unavailable' });
    assert.deepEqual(await verifyTurnstile('sample-token', settings, async () => {
      throw new DOMException('Timeout', 'TimeoutError');
    }), { status: 'unavailable' });
  });

  it('exposes only the configured site key and validates Turnstile request bodies in both runtimes', async (t) => {
    const previous = config.turnstile;
    t.after(() => { config.turnstile = previous; });
    const runtime = { TURNSTILE_SITE_KEY: 'public-test-key', TURNSTILE_SECRET: 'test-secret', TURNSTILE_HOSTNAMES: 'ip.example' };
    config.turnstile = getTurnstileConfig(runtime.TURNSTILE_SITE_KEY, runtime.TURNSTILE_SECRET, runtime.TURNSTILE_HOSTNAMES);
    const ctx = { waitUntil() {}, passThroughOnException() {} };
    const fastifyConfig = (await app.inject('/api/config')).json();
    const workerConfig = await (await worker.fetch(new Request('https://ip.example/api/config'), runtime, ctx)).json();
    for (const cfg of [fastifyConfig, workerConfig]) {
      assert.equal(cfg.turnstileSiteKey, 'public-test-key');
      assert.doesNotMatch(JSON.stringify(cfg), /test-secret/);
    }

    config.turnstile = null;
    assert.equal((await app.inject('/api/config')).json().turnstileSiteKey, undefined);
    for (const [payload, status] of [[{ token: '' }, 400], [{ token: 'a'.repeat(2049) }, 400], [{ token: 'sample-token' }, 503]] as const) {
      const response = await app.inject({ method: 'POST', url: '/api/environment/turnstile', payload });
      assert.equal(response.statusCode, status);
      const request = new Request('https://ip.example/api/environment/turnstile', {
        method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload),
      });
      assert.equal((await worker.fetch(request, {}, ctx)).status, status);
    }
  });

  it('classifies ISP categories and computes purity score accurately', () => {
    assert.equal(classifyIspCategory('Fixed Line ISP'), 'residential');
    assert.equal(classifyIspCategory('Data Center/Web Hosting/Transit'), 'hosting');
    assert.equal(classifyIspCategory('Commercial'), 'business');

    const pure = computePuritySummary({
      riskScores: [
        { source: 'AbuseIPDB', score: 0, displayValue: '0', level: 'low', status: 'ok' },
        { source: 'Scamalytics', score: 3, displayValue: '3', level: 'low', status: 'ok' },
      ],
      dnsbl: { checked: 16, listedCount: 0, entries: [] },
      ispMatrix: [
        { source: 'IPinfo', usageType: 'residential', companyType: 'residential', rawUsage: 'isp', rawCompany: 'isp', status: 'ok' },
      ],
      riskFlags: {
        proxy: false,
        vpn: false,
        tor: false,
        datacenter: false,
        relay: false,
        crawler: false,
        abuser: false,
        bogon: false,
      },
      isNative: true,
    });

    assert.ok(pure.purityScore >= 95);
    assert.equal(pure.level, 'very_low');
  });

  it('GET /api/health and /api/config return valid payloads', async () => {
    const h = await app.inject({ method: 'GET', url: '/api/health' });
    assert.equal(h.statusCode, 200);
    assert.equal(h.json().status, 'ok');

    const c = await app.inject({ method: 'GET', url: '/api/config' });
    assert.equal(c.statusCode, 200);
    assert.ok(Array.isArray(c.json().configuredProviders));
  });

  it('GET /api/demo/residential returns complete developer verdict & structure', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/demo/residential' });
    assert.equal(res.statusCode, 200);
    const body = res.json();
    assert.equal(body.basic.nativeLabel, 'native');
    assert.equal(body.verdict.status, 'clean');
    assert.equal(body.verdict.locationConsistent, true);
    assert.equal(body.ispMatrix.length, 6);
    assert.equal(body.riskScores.length, 5);
    assert.equal(body.unlocks.length, 9);

    const hr = await app.inject({ method: 'GET', url: '/api/demo/highrisk' });
    assert.equal(hr.statusCode, 200);
    assert.equal(hr.json().verdict.status, 'dirty');
    assert.ok(hr.json().verdict.redFlags.length >= 2);
  });

  it('rejects private/SSRF IPs on /api/probe and /api/reports', async () => {
    const p1 = await app.inject({ method: 'GET', url: '/api/probe?ip=127.0.0.1' });
    assert.equal(p1.statusCode, 422);

    const p2 = await app.inject({ method: 'GET', url: '/api/probe?ip=not-an-ip' });
    assert.equal(p2.statusCode, 400);

    const r1 = await app.inject({
      method: 'POST',
      url: '/api/reports',
      payload: { ip: '10.0.0.1', label: 'bad', unlocks: [] },
    });
    assert.equal(r1.statusCode, 400);
  });

  it('GET /agent.sh renders dynamic bash script with current host', async () => {
    const res = await app.inject({
      method: 'GET',
      url: '/agent.sh',
      headers: { host: 'ip.example.com', 'x-forwarded-proto': 'https' },
    });
    assert.equal(res.statusCode, 200);
    assert.ok(res.body.includes('SERVER_URL="https://ip.example.com"'));
    assert.ok(res.body.includes('ChatGPT'));
    assert.ok(res.body.includes('probe_ai_page "codex" "Codex" "https://chatgpt.com/codex/" "$CG_LOC"'));
    assert.ok(res.body.includes('$(trace_region "https://claude.ai/cdn-cgi/trace")'));
    assert.ok(res.body.includes('probe_gemini_page "https://gemini.google.com/"'));
    assert.ok(res.body.includes('Netflix'));
  });

  it('POST /api/reports persists report to SQLite and serves GET /api/reports/:id', async () => {
    const createRes = await app.inject({
      method: 'POST',
      url: '/api/reports',
      payload: {
        ip: '199.180.114.88',
        label: 'Test-CA-VPS',
        unlocks: [
          {
            id: 'netflix',
            name: 'Netflix',
            category: 'streaming',
            status: 'unlocked',
            region: 'CA',
            detail: '解锁 · CA',
            latencyMs: 88,
            mode: 'agent',
          },
        ],
      },
    });
    assert.equal(createRes.statusCode, 201);
    const created = createRes.json();
    assert.ok(created.id);
    assert.ok(created.url.includes(`/r/${created.id}`));

    const getRes = await app.inject({ method: 'GET', url: `/api/reports/${created.id}` });
    assert.equal(getRes.statusCode, 200);
    const fetched = getRes.json();
    assert.equal(fetched.label, 'Test-CA-VPS');
    assert.equal(fetched.unlocks[0].name, 'Netflix');

    const listRes = await app.inject({ method: 'GET', url: '/api/reports' });
    assert.equal(listRes.statusCode, 200);
    assert.ok(listRes.json().items.some((i: { id: string }) => i.id === created.id));
  });

  it('excludes dead/duplicate DNSBL zones and filters Spamhaus PBL & resolver blocks', () => {
    const zones = IPV4_RBL_LIST.map((r) => r.zone);
    assert.equal(zones.includes('dnsbl.sorbs.net'), false);
    assert.equal(zones.includes('ix.dnsbl.manitu.net'), false);
    assert.equal(zones.includes('cbl.abuseat.org'), false);
    assert.equal(zones.includes('bl.blocklist.de'), true);

    // Spamhaus PBL (127.0.0.10 / 127.0.0.11) on clean residential IP must NOT mark listed
    assert.deepEqual(classifyDnsblAnswers('zen.spamhaus.org', ['127.0.0.11']), {
      listed: false,
      code: null,
      status: 'ok',
    });

    // Spamhaus PBL + XBL together MUST still detect XBL abuse regardless of record order
    assert.deepEqual(classifyDnsblAnswers('zen.spamhaus.org', ['127.0.0.11', '127.0.0.4']), {
      listed: true,
      code: '127.0.0.4',
      status: 'ok',
    });

    // Public DNS refusal (127.255.255.254) must be marked skipped, not listed or clean ok
    assert.deepEqual(classifyDnsblAnswers('zen.spamhaus.org', ['127.255.255.254']), {
      listed: false,
      code: '127.255.255.254',
      status: 'skipped',
    });
  });

  it('applies multi-source consensus to avoid single-source VPN false positives', () => {
    const baseVotes = {
      proxy: [
        { source: 'ipapi', value: false },
        { source: 'ipdata', value: false },
        { source: 'Ipregistry', value: false },
      ],
      vpn: [
        { source: 'ipapi', value: true },
        { source: 'ipdata', value: false },
        { source: 'Ipregistry', value: false },
      ],
      tor: [
        { source: 'ipapi', value: false },
        { source: 'ipdata', value: false },
      ],
      datacenter: [],
      relay: [],
      crawler: [],
      abuser: [],
      bogon: [],
    };

    const singleHit = resolveRiskFlagsWithConsensus(baseVotes);
    assert.equal(singleHit.riskFlags.vpn, false);
    assert.deepEqual(singleHit.riskFlagEvidence.vpn, { positive: ['ipapi'], total: 3 });

    const verdict = buildDeveloperVerdict({
      basic: {
        ip: '199.180.114.88',
        version: 4,
        asn: 'AS21949',
        asOrg: 'Beanfield',
        registrationCountryCode: 'CA',
        registrationCountry: '加拿大',
        usageCountryCode: 'CA',
        usageCountry: '加拿大',
        region: 'Ontario',
        city: 'Markham',
        latitude: 43.85,
        longitude: -79.33,
        timezone: 'America/Toronto',
        isNative: true,
        nativeLabel: 'native',
        cidr: '199.180.112.0/21',
        rir: 'ARIN',
        rdns: null,
      },
      geoCompare: [],
      ispMatrix: [
        { source: 'ipdata', usageType: 'residential', companyType: 'unknown', rawUsage: 'isp', rawCompany: null, status: 'ok' },
      ],
      riskScores: [
        { source: 'AbuseIPDB', score: 0, displayValue: '0', level: 'very_low', status: 'ok' },
      ],
      riskFlags: singleHit.riskFlags,
      riskFlagEvidence: singleHit.riskFlagEvidence,
      dnsbl: { checked: 12, listedCount: 0, entries: [] },
    });
    assert.equal(verdict.status, 'caution');
    assert.ok(verdict.redFlags.some((f) => f.includes('单源预警') && f.includes('ipapi')));

    // 2/3 consensus MUST mark confirmed true
    const consensusHit = resolveRiskFlagsWithConsensus({
      ...baseVotes,
      vpn: [
        { source: 'ipapi', value: true },
        { source: 'ipdata', value: true },
        { source: 'Ipregistry', value: false },
      ],
    });
    assert.equal(consensusHit.riskFlags.vpn, true);
  });

  it('normalizes global RDAP country names and aliases beyond the old 20-country map', () => {
    assert.equal(normalizeCountryToken('Italy'), 'IT');
    assert.equal(normalizeCountryToken('Viet Nam'), 'VN');
    assert.equal(normalizeCountryToken('Vietnam'), 'VN');
    assert.equal(normalizeCountryToken('Türkiye'), 'TR');
    assert.equal(normalizeCountryToken('Czech Republic'), 'CZ');
    assert.equal(normalizeCountryToken('Poland'), 'PL');
    assert.equal(normalizeCountryToken('UK'), 'GB');
    assert.equal(normalizeCountryToken('United States of America.'), 'US');
  });

  it('uses separate region policies for Claude, Gemini web and Codex', () => {
    assert.equal(countryName('AU', 'zh'), '澳大利亚');
    assert.equal(countryName('AU', 'en'), 'Australia');
    assert.equal(countryName('JP', 'en'), 'Japan');

    const cases = [
      ['JP', 'supported_region', 'supported_region', 'supported_region'],
      ['HK', 'unsupported_region', 'supported_region', 'unsupported_region'],
      ['MO', 'unsupported_region', 'supported_region', 'unsupported_region'],
      ['CN', 'unsupported_region', 'workspace_only', 'unsupported_region'],
      ['AF', 'unsupported_region', 'unsupported_region', 'supported_region'],
      ['VE', 'unsupported_region', 'supported_region', 'unsupported_region'],
      ['UA', 'region_exceptions', 'supported_region', 'region_exceptions'],
      ['PR', 'supported_region', 'supported_region', 'unsupported_region'],
      ['IR', 'unsupported_region', 'unsupported_region', 'unsupported_region'],
      ['ZZ', 'unknown_region', 'unknown_region', 'unknown_region'],
    ] as const;

    for (const [country, ...reasons] of cases) {
      const { services } = evaluateAiStability({
        basic: { usageCountryCode: country },
        geoCompare: [],
        riskFlags: { vpn: null, proxy: null },
      });
      assert.deepEqual(services.map((service) => service.reasonCode), reasons, country);
      assert.deepEqual(
        services.map((service) => service.status),
        reasons.map((reason) => reason === 'supported_region'
          ? 'stable'
          : reason === 'unsupported_region' ? 'blocked' : 'caution'),
        country
      );
    }
  });

  it('uses network signals as service-specific cautions', () => {
    const base = {
      basic: { usageCountryCode: 'JP' },
      geoCompare: [],
      riskFlags: { datacenter: true, abuser: true, proxy: false, vpn: false },
      dnsbl: { listedCount: 1 },
    };
    const reasons = (input: Parameters<typeof evaluateAiStability>[0]) =>
      evaluateAiStability(input).services.map((service) => service.reasonCode);

    assert.equal(evaluateAiStability(base).overall, 'stable');
    assert.deepEqual(reasons({ ...base, riskFlags: { ...base.riskFlags, vpn: true } }), [
      'proxy_vpn', 'supported_region', 'proxy_vpn',
    ]);
    assert.deepEqual(reasons({ ...base, riskFlags: { ...base.riskFlags, proxy: true } }), [
      'supported_region', 'supported_region', 'proxy_vpn',
    ]);

    const hongKongGeo = {
      source: 'IPinfo', countryCode: 'HK', country: 'Hong Kong', region: null, city: null,
      asn: null, org: null, latencyMs: 50, status: 'ok' as const,
    };
    assert.deepEqual(reasons({ ...base, geoCompare: [hongKongGeo] }), [
      'geo_drift_restricted', 'supported_region', 'geo_drift_restricted',
    ]);

    const probe = { category: 'ai' as const, mode: 'agent' as const, region: null, detail: '', latencyMs: null };
    assert.deepEqual(reasons({
      ...base,
      unlocks: [
        { ...probe, id: 'claude', name: 'Claude', status: 'unreachable' },
        { ...probe, id: 'gemini', name: 'Gemini', status: 'blocked' },
        { ...probe, id: 'chatgpt', name: 'ChatGPT', status: 'blocked' },
      ],
    }), ['unreachable', 'probe_inconclusive', 'supported_region']);

    const codex = evaluateAiStability({
      ...base,
      unlocks: [{ ...probe, id: 'codex', name: 'Codex', status: 'unknown' }],
    });
    assert.equal(codex.overall, 'caution');
    assert.equal(codex.services[2]?.reasonCode, 'probe_inconclusive');
  });

  it('uses the observed country from each service trace before IP geolocation', () => {
    assert.equal(parseAiTraceRegion('colo=NRT\r\nloc=HK\r\n'), 'HK');
    assert.equal(parseAiTraceRegion('colo=NRT\nloc=XX\n'), null);
    assert.equal(parseAiTraceRegion('colo=NRT\n'), null);

    const item = { category: 'ai' as const, status: 'reachable' as const, detail: null, latencyMs: null };
    const assessment = evaluateAiStability({
      basic: { usageCountryCode: 'JP' },
      geoCompare: [],
      riskFlags: { vpn: false, proxy: false },
      unlocks: [
        { ...item, id: 'claude', name: 'Claude', region: 'HK', mode: 'agent' },
        { ...item, id: 'gemini', name: 'Gemini', region: 'CN', mode: 'agent' },
      ],
      clientUnlocks: [
        { ...item, id: 'codex', name: 'Codex', region: 'HK', mode: 'client_latency' },
      ],
    });
    assert.deepEqual(assessment.services.map(({ reasonCode }) => reasonCode), [
      'unsupported_region',
      'supported_region',
      'unsupported_region',
    ]);
  });

  it('uses Gemini page country codes for display and the existing region rules', () => {
    assert.equal(parseGeminiPageRegion('[0,2,1,200,"USA","en"]'), 'USA');
    assert.equal(parseGeminiPageRegion('[0,2,1,200,"ZZZ","en"]'), null);
    assert.equal(parseGeminiPageRegion('[0,2,1,200,"US","en"]'), null);
    assert.equal(parseGeminiPageRegion(''), null);
    assert.equal(getAiDetectedRegion('gemini', null, 'HKG'), 'HK');
    assert.equal(getAiDetectedRegion('gemini', null, 'MAC'), 'MO');

    const base = {
      basic: { usageCountryCode: 'JP' },
      geoCompare: [],
      riskFlags: { vpn: false, proxy: false },
    };
    const probe = {
      id: 'gemini', name: 'Gemini', category: 'ai' as const, mode: 'agent' as const,
      status: 'reachable' as const, detail: null, latencyMs: null,
    };
    const cases = [['HKG', 'supported_region'], ['CHN', 'workspace_only']] as const;
    for (const [region, reason] of cases) {
      const result = evaluateAiStability({ ...base, unlocks: [{ ...probe, region }] });
      assert.equal(result.services.find((service) => service.id === 'gemini')?.reasonCode, reason);
    }
  });
});
