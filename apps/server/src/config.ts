import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { getTurnstileConfig } from './utils/turnstile.ts';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const MONOREPO_ROOT = path.resolve(__dirname, '../../..');

function loadDotEnv(envPath: string, overrideEmpty = true): void {
  if (!fs.existsSync(envPath)) return;
  const raw = fs.readFileSync(envPath, 'utf8');
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    let val = trimmed.slice(eqIdx + 1).trim();
    if (
      (val.startsWith('"') && val.endsWith('"')) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    if (overrideEmpty ? !process.env[key] : true) {
      process.env[key] = val;
    }
  }
}

const DOT_ENV_PATH = path.join(MONOREPO_ROOT, '.env');
loadDotEnv(DOT_ENV_PATH, true);

function readBool(key: string, fallback: boolean): boolean {
  const v = process.env[key];
  if (v === undefined || v === '') return fallback;
  return ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
}

function readPosInt(key: string, fallback: number): number {
  const v = process.env[key];
  if (v === undefined || v === '') return fallback;
  const n = Number.parseInt(v, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

function readStr(key: string, fallback = ''): string {
  const v = process.env[key];
  return v !== undefined ? v : fallback;
}

function resolvePath(raw: string): string {
  return path.isAbsolute(raw) ? raw : path.resolve(MONOREPO_ROOT, raw);
}

export const config = {
  port: readPosInt('PORT', 3080),
  host: readStr('HOST', '0.0.0.0') || '0.0.0.0',
  publicUrl: readStr('PUBLIC_URL').replace(/\/+$/, ''),
  trustProxy: readBool('TRUST_PROXY', true),
  dataDir: resolvePath(readStr('DATA_DIR', path.join(MONOREPO_ROOT, 'data'))),
  cacheTtlGeoMs: readPosInt('CACHE_TTL_GEO_SEC', 86400) * 1000,
  cacheTtlRiskMs: readPosInt('CACHE_TTL_RISK_SEC', 21600) * 1000,
  cacheTtlDnsblMs: readPosInt('CACHE_TTL_DNSBL_SEC', 1800) * 1000,
  reportMaxItems: readPosInt('REPORT_MAX_ITEMS', 2000),
  rateLimitPerMin: readPosInt('RATE_LIMIT_PER_MIN', 45),
  geoipCityMmdb: resolvePath(readStr('GEOIP_CITY_MMDB', path.join(MONOREPO_ROOT, 'data/GeoLite2-City.mmdb'))),
  geoipAsnMmdb: resolvePath(readStr('GEOIP_ASN_MMDB', path.join(MONOREPO_ROOT, 'data/GeoLite2-ASN.mmdb'))),
  dnsLeak: {
    enabled: readBool('DNS_LEAK_ENABLED', false),
    port: readPosInt('DNS_LEAK_PORT', 5353),
    domain: readStr('DNS_LEAK_DOMAIN').trim().toLowerCase().replace(/^\.+|\.+$/g, ''),
  },
  echo: {
    ipv4: readStr('ECHO_IPV4_URL') || null,
    ipv6: readStr('ECHO_IPV6_URL') || null,
    cn: readStr('ECHO_CN_URL') || null,
    cf: readStr('ECHO_CF_URL') || null,
  },
  enableServerSelfUnlock: readBool('ENABLE_SERVER_SELF_UNLOCK', false),
  radarApiToken: readStr('CLOUDFLARE_RADAR_API_TOKEN').trim(),
  turnstile: getTurnstileConfig(readStr('TURNSTILE_SITE_KEY'), readStr('TURNSTILE_SECRET'), readStr('TURNSTILE_HOSTNAMES')),
  keys: {
    abuseipdb: readStr('ABUSEIPDB_API_KEY'),
    ipinfo: readStr('IPINFO_TOKEN'),
    ip2location: readStr('IP2LOCATION_API_KEY'),
    ipdata: readStr('IPDATA_API_KEY'),
    ipregistry: readStr('IPREGISTRY_API_KEY'),
    ipapiIs: readStr('IPAPI_IS_API_KEY'),
    dbip: readStr('DBIP_API_KEY'),
    scamalyticsKey: readStr('SCAMALYTICS_API_KEY'),
    scamalyticsUser: readStr('SCAMALYTICS_USER'),
  },
};

export function reloadApiKeysFromEnv(): void {
  if (!fs.existsSync(DOT_ENV_PATH)) return;
  loadDotEnv(DOT_ENV_PATH, false);
  config.keys.abuseipdb = readStr('ABUSEIPDB_API_KEY');
  config.keys.ipinfo = readStr('IPINFO_TOKEN');
  config.keys.ip2location = readStr('IP2LOCATION_API_KEY');
  config.keys.ipdata = readStr('IPDATA_API_KEY');
  config.keys.ipregistry = readStr('IPREGISTRY_API_KEY');
  config.keys.ipapiIs = readStr('IPAPI_IS_API_KEY');
  config.keys.dbip = readStr('DBIP_API_KEY');
  config.keys.scamalyticsKey = readStr('SCAMALYTICS_API_KEY');
  config.keys.scamalyticsUser = readStr('SCAMALYTICS_USER');
}

export function watchEnvFile(onReload?: (providers: string[]) => void): () => void {
  const listener = () => {
    reloadApiKeysFromEnv();
    onReload?.(listConfiguredProviders());
  };
  fs.watchFile(DOT_ENV_PATH, { interval: 2000, persistent: false }, listener);
  return () => fs.unwatchFile(DOT_ENV_PATH, listener);
}

export function listConfiguredProviders(): string[] {
  const list = ['RDAP', 'DNSBL', 'ipwho.is', 'ipapi', 'IPinfo'];
  if (config.keys.abuseipdb) list.push('AbuseIPDB');
  if (config.keys.ip2location) list.push('IP2Location');
  if (config.keys.ipdata) list.push('ipdata');
  if (config.keys.ipregistry) list.push('Ipregistry');
  if (config.keys.dbip) list.push('DB-IP');
  if (config.keys.scamalyticsKey && config.keys.scamalyticsUser) list.push('Scamalytics');
  return list;
}
