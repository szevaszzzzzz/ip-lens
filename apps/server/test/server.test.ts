import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { describe, it, before, after } from 'node:test';
import {
  buildDeveloperVerdict,
  classifyIspCategory,
  computePuritySummary,
  countryName,
  evaluateAiStability,
} from '@ip-lens/shared';
import { buildApp } from '../src/app.ts';
import { classifyDnsblAnswers, IPV4_RBL_LIST } from '../src/probes/dnsbl.ts';
import { resolveRiskFlagsWithConsensus } from '../src/probes/providers.ts';
import { normalizeCountryToken } from '../src/probes/rdap.ts';
import { isPrivateOrReservedIp, normalizeIp } from '../src/utils/ip.ts';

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

  it('evaluates Claude / Gemini / Codex stability accurately across IP profiles and supports bilingual country names', () => {
    assert.equal(countryName('AU', 'zh'), '澳大利亚');
    assert.equal(countryName('AU', 'en'), 'Australia');
    assert.equal(countryName('JP', 'en'), 'Japan');

    const baseCleanFlags = {
      proxy: false,
      vpn: false,
      tor: false,
      datacenter: false,
      relay: false,
      crawler: false,
      abuser: false,
      bogon: false,
    };

    const makeBasic = (cc: string) => ({
      ip: '1.1.1.1',
      version: 4 as const,
      asn: 'AS13335',
      asOrg: 'Cloudflare',
      registrationCountryCode: cc,
      registrationCountry: countryName(cc, 'zh'),
      usageCountryCode: cc,
      usageCountry: countryName(cc, 'zh'),
      region: null,
      city: null,
      latitude: null,
      longitude: null,
      timezone: null,
      isNative: true,
      nativeLabel: 'native' as const,
      cidr: null,
      rir: 'APNIC',
      rdns: null,
    });

    // 1. Clean residential IP in supported region -> all 3 stable
    const res = evaluateAiStability({
      basic: makeBasic('US'),
      geoCompare: [{ source: 'IPinfo', countryCode: 'US', country: '美国', region: null, city: null, asn: null, org: null, latencyMs: 50, status: 'ok' }],
      riskScores: [{ source: 'AbuseIPDB', score: 0, displayValue: '0', level: 'very_low', status: 'ok' }],
      riskFlags: baseCleanFlags,
      dnsbl: { checked: 14, listedCount: 0, entries: [] },
      ipKind: 'residential',
    });
    assert.equal(res.overall, 'stable');
    assert.deepEqual(res.services.map((s) => s.status), ['stable', 'stable', 'stable']);

    // 2. Clean datacenter IP in AU -> Gemini stable, Claude & Codex caution
    const dc = evaluateAiStability({
      basic: makeBasic('AU'),
      geoCompare: [{ source: 'IPinfo', countryCode: 'AU', country: '澳大利亚', region: null, city: null, asn: null, org: null, latencyMs: 50, status: 'ok' }],
      riskScores: [{ source: 'AbuseIPDB', score: 0, displayValue: '0', level: 'very_low', status: 'ok' }],
      riskFlags: { ...baseCleanFlags, datacenter: true },
      dnsbl: { checked: 14, listedCount: 0, entries: [] },
      ipKind: 'datacenter',
    });
    assert.equal(dc.overall, 'caution');
    assert.equal(dc.services.find((s) => s.id === 'claude')?.status, 'caution');
    assert.equal(dc.services.find((s) => s.id === 'gemini')?.status, 'stable');
    assert.equal(dc.services.find((s) => s.id === 'codex')?.status, 'caution');

    // 3. Unsupported region (HK) -> all 3 blocked
    const hk = evaluateAiStability({
      basic: makeBasic('HK'),
      geoCompare: [{ source: 'IPinfo', countryCode: 'HK', country: '中国香港', region: null, city: null, asn: null, org: null, latencyMs: 50, status: 'ok' }],
      riskScores: [],
      riskFlags: baseCleanFlags,
      dnsbl: { checked: 14, listedCount: 0, entries: [] },
      ipKind: 'residential',
    });
    assert.equal(hk.overall, 'blocked');
    assert.deepEqual(hk.services.map((s) => s.status), ['blocked', 'blocked', 'blocked']);
  });
});
