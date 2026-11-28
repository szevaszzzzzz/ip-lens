import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import { describe, it, before, after } from 'node:test';
import { computePuritySummary, classifyIspCategory } from '@ip-lens/shared';
import { buildApp } from '../src/app.ts';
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

  it('GET /api/demo/residential returns complete screenshot-matched structure', async () => {
    const res = await app.inject({ method: 'GET', url: '/api/demo/residential' });
    assert.equal(res.statusCode, 200);
    const body = res.json();
    assert.equal(body.basic.nativeLabel, 'native');
    assert.equal(body.ispMatrix.length, 6);
    assert.equal(body.riskScores.length, 5);
    assert.equal(body.unlocks.length, 9);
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
});
