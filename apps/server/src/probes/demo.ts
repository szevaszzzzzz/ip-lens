import {
  buildDeveloperVerdict,
  computePuritySummary,
  evaluateAiStability,
  type ProbeReport,
} from '@ip-lens/shared';

export type DemoProfileKey = 'residential' | 'datacenter' | 'highrisk';

export function buildDemoReport(profile: DemoProfileKey): ProbeReport {
  const now = new Date().toISOString();

  if (profile === 'datacenter') {
    const ispMatrix = [
      { source: 'AbuseIPDB', usageType: 'hosting', companyType: 'unknown', rawUsage: 'Data Center/Web Hosting/Transit', rawCompany: null, status: 'ok' },
      { source: 'IP2Location', usageType: 'hosting', companyType: 'unknown', rawUsage: 'DCH', rawCompany: null, status: 'ok' },
      { source: 'ipapi', usageType: 'hosting', companyType: 'hosting', rawUsage: 'hosting', rawCompany: 'hosting', status: 'ok' },
      { source: 'ipdata', usageType: 'hosting', companyType: 'unknown', rawUsage: 'hosting', rawCompany: null, status: 'ok' },
      { source: 'IPinfo', usageType: 'hosting', companyType: 'hosting', rawUsage: 'hosting', rawCompany: 'hosting', status: 'ok' },
      { source: 'Ipregistry', usageType: 'hosting', companyType: 'business', rawUsage: 'hosting', rawCompany: 'business', status: 'ok' },
    ] as const;

    const riskScores = [
      { source: 'AbuseIPDB', score: 18, displayValue: '18', level: 'low', status: 'ok' },
      { source: 'DB-IP', score: 50, displayValue: 'medium', level: 'medium', status: 'ok' },
      { source: 'IP2Location', score: 34, displayValue: '34', level: 'medium', status: 'ok' },
      { source: 'ipapi', score: 12, displayValue: '12', level: 'low', status: 'ok' },
      { source: 'Scamalytics', score: 42, displayValue: '42', level: 'medium', status: 'ok' },
    ] as const;

    const dnsbl = {
      checked: 14,
      listedCount: 1,
      entries: [
        { zone: 'zen.spamhaus.org', name: 'Spamhaus ZEN', listed: false, code: null, weight: 30, status: 'ok' as const },
        { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT L1', listed: true, code: '127.0.0.2', weight: 15, status: 'ok' as const },
        { zone: 'b.barracudacentral.org', name: 'Barracuda', listed: false, code: null, weight: 25, status: 'ok' as const },
        { zone: 'bl.spamcop.net', name: 'SpamCop', listed: false, code: null, weight: 20, status: 'ok' as const },
      ],
    };

    const riskFlags = {
      proxy: false,
      vpn: false,
      tor: false,
      datacenter: true,
      relay: false,
      crawler: false,
      abuser: false,
      bogon: false,
    };

    const basic = {
      ip: '104.238.152.44',
      version: 4 as const,
      asn: 'AS20473',
      asOrg: 'The Constant Company, LLC',
      registrationCountryCode: 'NL',
      registrationCountry: '荷兰',
      usageCountryCode: 'US',
      usageCountry: '美国',
      region: '加利福尼亚',
      city: '洛杉矶',
      latitude: 34.0522,
      longitude: -118.2437,
      timezone: 'America/Los_Angeles',
      isNative: false,
      nativeLabel: 'broadcast' as const,
      cidr: '104.238.128.0/18',
      rir: 'ARIN',
      rdns: '104.238.152.44.vultrusercontent.com',
    };
    const geoCompare = [
      { source: 'MaxMind (本地)', countryCode: 'US', country: '美国', region: '加利福尼亚', city: '洛杉矶', asn: 'AS20473', org: 'The Constant Company, LLC', latencyMs: 1, status: 'ok' as const },
      { source: 'IPinfo', countryCode: 'US', country: '美国', region: 'California', city: 'Los Angeles', asn: 'AS20473', org: 'The Constant Company', latencyMs: 84, status: 'ok' as const },
      { source: 'ipapi', countryCode: 'US', country: '美国', region: 'California', city: 'Los Angeles', asn: 'AS20473', org: 'AS-VULTR', latencyMs: 112, status: 'ok' as const },
      { source: 'DB-IP', countryCode: 'US', country: '美国', region: 'California', city: 'Los Angeles', asn: null, org: null, latencyMs: 95, status: 'ok' as const },
    ];

    const verdict = buildDeveloperVerdict({
      basic,
      geoCompare,
      ispMatrix: [...ispMatrix],
      riskScores: [...riskScores],
      riskFlags,
      dnsbl,
    });

    const unlocks = [
      { id: 'chatgpt', name: 'ChatGPT', category: 'ai' as const, status: 'unlocked' as const, region: 'US', detail: '解锁 · US', latencyMs: 120, mode: 'agent' as const },
      { id: 'claude', name: 'Claude', category: 'ai' as const, status: 'unlocked' as const, region: null, detail: '解锁', latencyMs: 132, mode: 'agent' as const },
      { id: 'disneyplus', name: 'DisneyPlus', category: 'streaming' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 165, mode: 'agent' as const },
      { id: 'gemini', name: 'Gemini', category: 'ai' as const, status: 'unlocked' as const, region: 'US', detail: '解锁 · Los Angeles, US', latencyMs: 110, mode: 'agent' as const },
      { id: 'netflix', name: 'Netflix', category: 'streaming' as const, status: 'originals_only' as const, region: 'US', detail: '仅自制剧', latencyMs: 148, mode: 'agent' as const },
      { id: 'primevideo', name: 'PrimeVideo', category: 'streaming' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 140, mode: 'agent' as const },
      { id: 'reddit', name: 'Reddit', category: 'social' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 155, mode: 'agent' as const },
      { id: 'tiktok', name: 'TikTok', category: 'social' as const, status: 'unlocked' as const, region: 'US', detail: '解锁 · US', latencyMs: 170, mode: 'agent' as const },
      { id: 'youtube', name: 'YouTube', category: 'streaming' as const, status: 'unlocked' as const, region: 'US', detail: '解锁 · US', latencyMs: 92, mode: 'agent' as const },
    ];

    return {
      label: '演示：美国广播机房 VPS',
      createdAt: now,
      sourceMode: 'demo',
      cached: false,
      durationMs: 28,
      basic,
      geoCompare,
      ispMatrix: [...ispMatrix],
      riskScores: [...riskScores],
      riskFlags,
      dnsbl,
      purity: computePuritySummary({
        riskScores: [...riskScores],
        dnsbl,
        ispMatrix: [...ispMatrix],
        riskFlags,
        isNative: false,
      }),
      verdict,
      aiStability: evaluateAiStability({
        basic,
        geoCompare,
        riskScores: [...riskScores],
        riskFlags,
        dnsbl,
        ipKind: verdict.ipKind,
        unlocks,
      }),
      unlocks,
      mail: [
        { provider: 'Gmail', host: 'gmail-smtp-in.l.google.com', port25Open: false, banner: null, latencyMs: null },
        { provider: 'Outlook', host: 'outlook-com.olc.protection.outlook.com', port25Open: false, banner: null, latencyMs: null },
        { provider: 'QQ Mail', host: 'mx3.qq.com', port25Open: false, banner: null, latencyMs: null },
      ],
    };
  }

  if (profile === 'highrisk') {
    const ispMatrix = [
      { source: 'AbuseIPDB', usageType: 'hosting', companyType: 'unknown', rawUsage: 'Data Center/Proxy', rawCompany: null, status: 'ok' },
      { source: 'IP2Location', usageType: 'hosting', companyType: 'unknown', rawUsage: 'DCH/PUB', rawCompany: null, status: 'ok' },
      { source: 'ipapi', usageType: 'hosting', companyType: 'hosting', rawUsage: 'hosting', rawCompany: 'hosting', status: 'ok' },
      { source: 'ipdata', usageType: 'hosting', companyType: 'unknown', rawUsage: 'hosting', rawCompany: null, status: 'ok' },
      { source: 'IPinfo', usageType: 'hosting', companyType: 'hosting', rawUsage: 'hosting', rawCompany: 'hosting', status: 'ok' },
      { source: 'Ipregistry', usageType: 'hosting', companyType: 'hosting', rawUsage: 'hosting', rawCompany: 'hosting', status: 'ok' },
    ] as const;

    const riskScores = [
      { source: 'AbuseIPDB', score: 88, displayValue: '88', level: 'critical', status: 'ok' },
      { source: 'DB-IP', score: 85, displayValue: 'high', level: 'high', status: 'ok' },
      { source: 'IP2Location', score: 92, displayValue: '92', level: 'critical', status: 'ok' },
      { source: 'ipapi', score: 74, displayValue: '74', level: 'high', status: 'ok' },
      { source: 'Scamalytics', score: 96, displayValue: '96', level: 'critical', status: 'ok' },
    ] as const;

    const dnsbl = {
      checked: 14,
      listedCount: 4,
      entries: [
        { zone: 'zen.spamhaus.org', name: 'Spamhaus ZEN', listed: true, code: '127.0.0.4', weight: 30, status: 'ok' as const },
        { zone: 'b.barracudacentral.org', name: 'Barracuda', listed: true, code: '127.0.0.2', weight: 25, status: 'ok' as const },
        { zone: 'bl.spamcop.net', name: 'SpamCop', listed: true, code: '127.0.0.2', weight: 20, status: 'ok' as const },
        { zone: 'tor.dan.me.uk', name: 'Dan.me.uk Tor', listed: true, code: '127.0.0.100', weight: 25, status: 'ok' as const },
      ],
    };

    const riskFlags = {
      proxy: true,
      vpn: true,
      tor: true,
      datacenter: true,
      relay: false,
      crawler: true,
      abuser: true,
      bogon: false,
    };

    const basic = {
      ip: '185.220.101.42',
      version: 4 as const,
      asn: 'AS205100',
      asOrg: 'F3 Netze e.V.',
      registrationCountryCode: 'DE',
      registrationCountry: '德国',
      usageCountryCode: 'DE',
      usageCountry: '德国',
      region: '黑森州',
      city: '法兰克福',
      latitude: 50.1109,
      longitude: 8.6821,
      timezone: 'Europe/Berlin',
      isNative: true,
      nativeLabel: 'native' as const,
      cidr: '185.220.101.0/24',
      rir: 'RIPE NCC',
      rdns: 'tor-exit-42.for-privacy.net',
    };
    const geoCompare = [
      { source: 'IPinfo', countryCode: 'DE', country: '德国', region: 'Hesse', city: 'Frankfurt', asn: 'AS205100', org: 'F3 Netze e.V.', latencyMs: 75, status: 'ok' as const },
      { source: 'ipapi', countryCode: 'DE', country: '德国', region: 'Hesse', city: 'Frankfurt', asn: 'AS205100', org: 'F3 Netze', latencyMs: 92, status: 'ok' as const },
    ];

    const verdict = buildDeveloperVerdict({
      basic,
      geoCompare,
      ispMatrix: [...ispMatrix],
      riskScores: [...riskScores],
      riskFlags,
      dnsbl,
    });

    const unlocks = [
      { id: 'chatgpt', name: 'ChatGPT', category: 'ai' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 210, mode: 'agent' as const },
      { id: 'claude', name: 'Claude', category: 'ai' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 190, mode: 'agent' as const },
      { id: 'disneyplus', name: 'DisneyPlus', category: 'streaming' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 220, mode: 'agent' as const },
      { id: 'gemini', name: 'Gemini', category: 'ai' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 185, mode: 'agent' as const },
      { id: 'netflix', name: 'Netflix', category: 'streaming' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 230, mode: 'agent' as const },
      { id: 'primevideo', name: 'PrimeVideo', category: 'streaming' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 205, mode: 'agent' as const },
      { id: 'reddit', name: 'Reddit', category: 'social' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 198, mode: 'agent' as const },
      { id: 'tiktok', name: 'TikTok', category: 'social' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 240, mode: 'agent' as const },
      { id: 'youtube', name: 'YouTube', category: 'streaming' as const, status: 'unlocked' as const, region: 'DE', detail: '解锁 · DE', latencyMs: 140, mode: 'agent' as const },
    ];

    return {
      label: '演示：高危公共代理 / Tor 出口',
      createdAt: now,
      sourceMode: 'demo',
      cached: false,
      durationMs: 31,
      basic,
      geoCompare,
      ispMatrix: [...ispMatrix],
      riskScores: [...riskScores],
      riskFlags,
      dnsbl,
      purity: computePuritySummary({
        riskScores: [...riskScores],
        dnsbl,
        ispMatrix: [...ispMatrix],
        riskFlags,
        isNative: true,
      }),
      verdict,
      aiStability: evaluateAiStability({
        basic,
        geoCompare,
        riskScores: [...riskScores],
        riskFlags,
        dnsbl,
        ipKind: verdict.ipKind,
        unlocks,
      }),
      unlocks,
    };
  }

  // Default: 'residential' — mirrors the uploaded Canadian Native Residential IP screenshot!
  const ispMatrix = [
    { source: 'AbuseIPDB', usageType: 'residential', companyType: 'unknown', rawUsage: 'Fixed Line ISP', rawCompany: null, status: 'ok' },
    { source: 'IP2Location', usageType: 'residential', companyType: 'unknown', rawUsage: 'ISP', rawCompany: null, status: 'ok' },
    { source: 'ipapi', usageType: 'residential', companyType: 'business', rawUsage: 'isp', rawCompany: 'business', status: 'ok' },
    { source: 'ipdata', usageType: 'residential', companyType: 'unknown', rawUsage: 'isp', rawCompany: null, status: 'ok' },
    { source: 'IPinfo', usageType: 'residential', companyType: 'residential', rawUsage: 'isp', rawCompany: 'isp', status: 'ok' },
    { source: 'Ipregistry', usageType: 'residential', companyType: 'residential', rawUsage: 'isp', rawCompany: 'isp', status: 'ok' },
  ] as const;

  const riskScores = [
    { source: 'AbuseIPDB', score: 0, displayValue: '0', level: 'low', status: 'ok' },
    { source: 'DB-IP', score: 10, displayValue: 'low', level: 'low', status: 'ok' },
    { source: 'IP2Location', score: 0, displayValue: '0', level: 'low', status: 'ok' },
    { source: 'ipapi', score: 0, displayValue: '0', level: 'very_low', status: 'ok' },
    { source: 'Scamalytics', score: 3, displayValue: '3', level: 'low', status: 'ok' },
  ] as const;

  const dnsbl = {
    checked: 14,
    listedCount: 0,
    entries: [
      { zone: 'zen.spamhaus.org', name: 'Spamhaus ZEN', listed: false, code: null, weight: 30, status: 'ok' as const },
      { zone: 'b.barracudacentral.org', name: 'Barracuda', listed: false, code: null, weight: 25, status: 'ok' as const },
      { zone: 'bl.spamcop.net', name: 'SpamCop', listed: false, code: null, weight: 20, status: 'ok' as const },
      { zone: 'bl.blocklist.de', name: 'Blocklist.de', listed: false, code: null, weight: 20, status: 'ok' as const },
      { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT L1', listed: false, code: null, weight: 15, status: 'ok' as const },
      { zone: 'psbl.surriel.com', name: 'PSBL', listed: false, code: null, weight: 15, status: 'ok' as const },
      { zone: 'dnsbl.dronebl.org', name: 'DroneBL', listed: false, code: null, weight: 25, status: 'ok' as const },
      { zone: 'bl.mailspike.net', name: 'Mailspike', listed: false, code: null, weight: 20, status: 'ok' as const },
    ],
  };

  const riskFlags = {
    proxy: false,
    vpn: false,
    tor: false,
    datacenter: false,
    relay: false,
    crawler: false,
    abuser: false,
    bogon: false,
  };

  const basic = {
    ip: '199.180.114.88',
    version: 4 as const,
    asn: 'AS21949',
    asOrg: 'Beanfield Technologies Inc.',
    registrationCountryCode: 'CA',
    registrationCountry: '加拿大',
    usageCountryCode: 'CA',
    usageCountry: '加拿大',
    region: '安大略',
    city: '万锦市',
    latitude: 43.8561,
    longitude: -79.337,
    timezone: 'America/Toronto',
    isNative: true,
    nativeLabel: 'native' as const,
    cidr: '199.180.112.0/21',
    rir: 'ARIN',
    rdns: 'cpe-199-180-114-88.beanfield.com',
  };
  const geoCompare = [
    { source: 'MaxMind (本地)', countryCode: 'CA', country: '加拿大', region: '安大略', city: '万锦市', asn: 'AS21949', org: 'Beanfield Technologies Inc.', latencyMs: 1, status: 'ok' as const },
    { source: 'IPinfo', countryCode: 'CA', country: '加拿大', region: 'Ontario', city: 'Markham', asn: 'AS21949', org: 'Beanfield Technologies Inc.', latencyMs: 68, status: 'ok' as const },
    { source: 'ipapi', countryCode: 'CA', country: '加拿大', region: 'Ontario', city: 'Markham', asn: 'AS21949', org: 'Beanfield Metroconnect', latencyMs: 85, status: 'ok' as const },
    { source: 'IP2Location', countryCode: 'CA', country: '加拿大', region: 'Ontario', city: 'Markham', asn: 'AS21949', org: 'Beanfield Technologies Inc.', latencyMs: 74, status: 'ok' as const },
    { source: 'DB-IP', countryCode: 'CA', country: '加拿大', region: 'Ontario', city: 'Markham', asn: null, org: null, latencyMs: 79, status: 'ok' as const },
  ];

  const verdict = buildDeveloperVerdict({
    basic,
    geoCompare,
    ispMatrix: [...ispMatrix],
    riskScores: [...riskScores],
    riskFlags,
    dnsbl,
  });

  const unlocks = [
    { id: 'chatgpt', name: 'ChatGPT', category: 'ai' as const, status: 'unlocked' as const, region: 'CA', detail: '解锁 · CA', latencyMs: 92, mode: 'agent' as const },
    { id: 'claude', name: 'Claude', category: 'ai' as const, status: 'unlocked' as const, region: null, detail: '解锁', latencyMs: 105, mode: 'agent' as const },
    { id: 'disneyplus', name: 'DisneyPlus', category: 'streaming' as const, status: 'blocked' as const, region: null, detail: '屏蔽', latencyMs: 140, mode: 'agent' as const },
    { id: 'gemini', name: 'Gemini', category: 'ai' as const, status: 'unlocked' as const, region: 'Markham, ON, Canada', detail: '解锁 · Markham, ON, Canada', latencyMs: 88, mode: 'agent' as const },
    { id: 'netflix', name: 'Netflix', category: 'streaming' as const, status: 'unlocked' as const, region: 'CA', detail: '解锁 · CA', latencyMs: 112, mode: 'agent' as const },
    { id: 'primevideo', name: 'PrimeVideo', category: 'streaming' as const, status: 'unlocked' as const, region: 'CA', detail: '解锁 · CA', latencyMs: 119, mode: 'agent' as const },
    { id: 'reddit', name: 'Reddit', category: 'social' as const, status: 'unlocked' as const, region: null, detail: '解锁', latencyMs: 96, mode: 'agent' as const },
    { id: 'tiktok', name: 'TikTok', category: 'social' as const, status: 'unlocked' as const, region: 'CA', detail: '解锁 · CA', latencyMs: 134, mode: 'agent' as const },
    { id: 'youtube', name: 'YouTube', category: 'streaming' as const, status: 'unlocked' as const, region: 'CA', detail: '解锁 · CA', latencyMs: 72, mode: 'agent' as const },
  ];

  return {
    label: '演示：加拿大原生家宽 IP (对标图例)',
    createdAt: now,
    sourceMode: 'demo',
    cached: false,
    durationMs: 24,
    basic,
    geoCompare,
    ispMatrix: [...ispMatrix],
    riskScores: [...riskScores],
    riskFlags,
    dnsbl,
    purity: computePuritySummary({
      riskScores: [...riskScores],
      dnsbl,
      ispMatrix: [...ispMatrix],
      riskFlags,
      isNative: true,
    }),
    verdict,
    aiStability: evaluateAiStability({
      basic,
      geoCompare,
      riskScores: [...riskScores],
      riskFlags,
      dnsbl,
      ipKind: verdict.ipKind,
      unlocks,
    }),
    unlocks,
    mail: [
      { provider: 'Gmail', host: 'gmail-smtp-in.l.google.com', port25Open: true, banner: '220 mx.google.com ESMTP', latencyMs: 64 },
      { provider: 'Outlook', host: 'outlook-com.olc.protection.outlook.com', port25Open: true, banner: '220 SN1PEPF0002', latencyMs: 78 },
      { provider: 'Yahoo', host: 'mta5.am0.yahoodns.net', port25Open: true, banner: '220 mtaproxy', latencyMs: 82 },
      { provider: 'QQ Mail', host: 'mx3.qq.com', port25Open: true, banner: '220 newxmesmtplogicsvrsza', latencyMs: 195 },
      { provider: '163 Mail', host: '163mx01.mxmail.netease.com', port25Open: true, banner: '220 163.com Anti-spam GT', latencyMs: 210 },
    ],
  };
}
