// Minimal Workers runtime types for D1, Assets, CacheStorage, and ExecutionContext
export interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<{ results: T[] }>;
  run(): Promise<{ success: boolean }>;
}

export interface D1Database {
  prepare(query: string): D1PreparedStatement;
  exec(query: string): Promise<unknown>;
}

export interface Fetcher {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

export interface WorkerExecutionContext {
  waitUntil(promise: Promise<unknown>): void;
  passThroughOnException(): void;
}

export interface WorkerEnv {
  ASSETS?: Fetcher;
  DB?: D1Database;
  PUBLIC_URL?: string;
  CACHE_TTL_GEO_SEC?: string;
  CACHE_TTL_RISK_SEC?: string;
  CACHE_TTL_DNSBL_SEC?: string;
  REPORT_MAX_ITEMS?: string;
  ECHO_IPV4_URL?: string;
  ECHO_IPV6_URL?: string;
  ECHO_CN_URL?: string;
  ECHO_CF_URL?: string;
  CLOUDFLARE_RADAR_API_TOKEN?: string;
  TURNSTILE_SITE_KEY?: string;
  TURNSTILE_SECRET?: string;
  TURNSTILE_HOSTNAMES?: string;
  ABUSEIPDB_API_KEY?: string;
  IPINFO_TOKEN?: string;
  IP2LOCATION_API_KEY?: string;
  IPDATA_API_KEY?: string;
  IPREGISTRY_API_KEY?: string;
  IPAPI_IS_API_KEY?: string;
  DBIP_API_KEY?: string;
  SCAMALYTICS_API_KEY?: string;
  SCAMALYTICS_USER?: string;
}
