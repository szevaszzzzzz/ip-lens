import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { LRUCache } from 'lru-cache';
import type { ProbeReport } from '@ip-lens/shared';

export class SingleflightCache<T extends object> {
  private cache: LRUCache<string, T>;
  private inFlight = new Map<string, Promise<T>>();

  constructor(max = 2000, defaultTtlMs = 21600_000) {
    this.cache = new LRUCache<string, T>({
      max,
      ttl: defaultTtlMs,
    });
  }

  get(key: string): T | undefined {
    return this.cache.get(key);
  }

  set(key: string, value: T, ttlMs?: number): void {
    this.cache.set(key, value, ttlMs ? { ttl: ttlMs } : undefined);
  }

  async getOrSet(
    key: string,
    ttlMs: number,
    factory: () => Promise<T>
  ): Promise<{ value: T; hit: boolean }> {
    const existing = this.cache.get(key);
    if (existing !== undefined) {
      return { value: existing, hit: true };
    }
    const pending = this.inFlight.get(key);
    if (pending) {
      return { value: await pending, hit: true };
    }
    const promise = factory()
      .then((val) => {
        this.cache.set(key, val, { ttl: ttlMs });
        return val;
      })
      .finally(() => {
        this.inFlight.delete(key);
      });
    this.inFlight.set(key, promise);
    return { value: await promise, hit: false };
  }

  size(): number {
    return this.cache.size;
  }

  clear(): void {
    this.cache.clear();
  }
}

export interface ReportSummaryItem {
  id: string;
  ip: string;
  label: string;
  usageCountry: string;
  asn: string | null;
  isNative: boolean | null;
  purityScore: number;
  createdAt: string;
}

export interface DnsLeakHit {
  resolverIp: string;
  qname: string;
  seenAt: string;
}

export class AppDatabase {
  private db: DatabaseSync;
  private maxReports: number;
  private dnsHits = new LRUCache<string, DnsLeakHit[]>({
    max: 5000,
    ttl: 5 * 60 * 1000,
  });

  constructor(dataDir: string, maxReports = 2000) {
    fs.mkdirSync(dataDir, { recursive: true });
    this.maxReports = maxReports;
    const dbPath = path.join(dataDir, 'ip-lens.sqlite');
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      CREATE TABLE IF NOT EXISTS reports (
        id TEXT PRIMARY KEY,
        ip TEXT NOT NULL,
        label TEXT NOT NULL DEFAULT '',
        usage_country TEXT NOT NULL DEFAULT '-',
        asn TEXT,
        is_native INTEGER,
        purity_score INTEGER NOT NULL DEFAULT 0,
        payload TEXT NOT NULL,
        created_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_reports_created_at ON reports(created_at DESC);
    `);
  }

  saveReport(report: ProbeReport): ProbeReport {
    const id = report.id && /^[a-f0-9]{8,16}$/i.test(report.id)
      ? report.id
      : crypto.randomBytes(5).toString('hex');
    const saved: ProbeReport = {
      ...report,
      id,
      createdAt: report.createdAt || new Date().toISOString(),
    };
    const stmt = this.db.prepare(`
      INSERT OR REPLACE INTO reports
      (id, ip, label, usage_country, asn, is_native, purity_score, payload, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    stmt.run(
      id,
      saved.basic.ip,
      saved.label ?? '',
      saved.basic.usageCountry,
      saved.basic.asn,
      saved.basic.isNative === null ? null : saved.basic.isNative ? 1 : 0,
      saved.purity.purityScore,
      JSON.stringify(saved),
      saved.createdAt
    );
    this.pruneOldReports();
    return saved;
  }

  getReport(id: string): ProbeReport | null {
    if (!/^[a-f0-9]{8,16}$/i.test(id)) return null;
    const row = this.db
      .prepare('SELECT payload FROM reports WHERE id = ?')
      .get(id) as { payload: string } | undefined;
    if (!row) return null;
    try {
      return JSON.parse(row.payload) as ProbeReport;
    } catch {
      return null;
    }
  }

  listRecentReports(limit = 15): ReportSummaryItem[] {
    const rows = this.db
      .prepare(
        `SELECT id, ip, label, usage_country, asn, is_native, purity_score, created_at
         FROM reports ORDER BY created_at DESC LIMIT ?`
      )
      .all(limit) as Array<{
      id: string;
      ip: string;
      label: string;
      usage_country: string;
      asn: string | null;
      is_native: number | null;
      purity_score: number;
      created_at: string;
    }>;

    return rows.map((r) => ({
      id: r.id,
      ip: r.ip,
      label: r.label,
      usageCountry: r.usage_country,
      asn: r.asn,
      isNative: r.is_native === null ? null : r.is_native === 1,
      purityScore: r.purity_score,
      createdAt: r.created_at,
    }));
  }

  recordDnsLeakHit(token: string, resolverIp: string, qname: string): void {
    const cleanToken = token.toLowerCase();
    const list = this.dnsHits.get(cleanToken) ?? [];
    if (!list.some((item) => item.resolverIp === resolverIp)) {
      list.push({ resolverIp, qname, seenAt: new Date().toISOString() });
      this.dnsHits.set(cleanToken, list);
    }
  }

  getDnsLeakHits(token: string): DnsLeakHit[] {
    return this.dnsHits.get(token.toLowerCase()) ?? [];
  }

  private pruneOldReports(): void {
    const countRow = this.db.prepare('SELECT COUNT(*) as cnt FROM reports').get() as { cnt: number };
    if (countRow.cnt <= this.maxReports) return;
    const excess = countRow.cnt - this.maxReports;
    this.db
      .prepare(
        `DELETE FROM reports WHERE id IN (
           SELECT id FROM reports ORDER BY created_at ASC LIMIT ?
         )`
      )
      .run(excess);
  }

  close(): void {
    this.db.close();
  }
}
