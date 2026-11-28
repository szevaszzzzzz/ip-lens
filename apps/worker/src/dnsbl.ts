import type { DnsblEntry, DnsblSummary } from '@ip-lens/shared';
import { fetchJson, getIpVersion, reverseIpv4 } from './utils.ts';

interface RblDefinition {
  zone: string;
  name: string;
  weight: number;
}

const IPV4_RBL_LIST: RblDefinition[] = [
  { zone: 'zen.spamhaus.org', name: 'Spamhaus ZEN', weight: 30 },
  { zone: 'b.barracudacentral.org', name: 'Barracuda', weight: 25 },
  { zone: 'bl.spamcop.net', name: 'SpamCop', weight: 20 },
  { zone: 'bl.blocklist.de', name: 'Blocklist.de', weight: 20 },
  { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT L1', weight: 15 },
  { zone: 'psbl.surriel.com', name: 'PSBL', weight: 15 },
  { zone: 'dnsbl.dronebl.org', name: 'DroneBL', weight: 25 },
  { zone: 'all.s5h.net', name: 'S5H', weight: 15 },
  { zone: 'bl.mailspike.net', name: 'Mailspike', weight: 20 },
  { zone: 'rbl.interserver.net', name: 'InterServer', weight: 15 },
  { zone: 'ubl.unsubscore.com', name: 'LashBack UBL', weight: 15 },
  { zone: 'truncate.gbudb.net', name: 'GBUdb Truncate', weight: 15 },
  { zone: 'tor.dan.me.uk', name: 'Dan.me.uk Tor', weight: 25 },
  { zone: 'rbl.efnetrbl.org', name: 'EFnet RBL', weight: 15 },
];

const SPAMHAUS_PBL_CODES = new Set(['127.0.0.10', '127.0.0.11']);
const SPAMHAUS_ABUSE_CODES = new Set([
  '127.0.0.2',
  '127.0.0.3',
  '127.0.0.4',
  '127.0.0.5',
  '127.0.0.6',
  '127.0.0.7',
  '127.0.0.9',
]);

interface DohResponse {
  Status?: number;
  Answer?: Array<{ type?: number; data?: string }>;
}

function classifyDnsblAnswers(
  zone: string,
  answers: string[]
): { listed: boolean; code: string | null; status: 'ok' | 'skipped' } {
  const loopback = answers.filter((a) => a.startsWith('127.'));
  if (loopback.length === 0) return { listed: false, code: null, status: 'ok' };

  const queryErrorCode = loopback.find((a) => a.startsWith('127.255.255.'));
  const validCodes = loopback.filter((a) => !a.startsWith('127.255.255.'));
  if (validCodes.length === 0 && queryErrorCode) {
    return { listed: false, code: queryErrorCode, status: 'skipped' };
  }

  if (zone === 'zen.spamhaus.org') {
    const abuseCode = validCodes.find((a) => SPAMHAUS_ABUSE_CODES.has(a));
    if (abuseCode) return { listed: true, code: abuseCode, status: 'ok' };
    if (validCodes.every((a) => SPAMHAUS_PBL_CODES.has(a))) {
      return { listed: false, code: null, status: 'ok' };
    }
    return { listed: false, code: null, status: 'ok' };
  }

  if (zone === 'bl.mailspike.net') {
    const badCode = validCodes.find(
      (a) => a === '127.0.0.2' || a === '127.0.0.10' || a === '127.0.0.11' || a === '127.0.0.12'
    );
    return badCode
      ? { listed: true, code: badCode, status: 'ok' }
      : { listed: false, code: null, status: 'ok' };
  }

  return { listed: true, code: validCodes[0] ?? null, status: 'ok' };
}

async function queryDoh(name: string, type: 'A' | 'PTR'): Promise<DohResponse | null> {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await fetchJson<DohResponse>(url, {
    timeoutMs: 2500,
    headers: { Accept: 'application/dns-json' },
  });
  if (res.ok && res.data) return res.data;
  const fallback = await fetchJson<DohResponse>(
    `https://dns.google/resolve?name=${encodeURIComponent(name)}&type=${type}`,
    { timeoutMs: 2500 }
  );
  return fallback.ok ? fallback.data : null;
}

export async function probeDnsblDoh(ip: string): Promise<DnsblSummary> {
  if (getIpVersion(ip) !== 4) {
    return { checked: 0, listedCount: 0, entries: [] };
  }

  const rev = reverseIpv4(ip);
  const entries = await Promise.all(
    IPV4_RBL_LIST.map(async (rbl): Promise<DnsblEntry> => {
      const host = `${rev}.${rbl.zone}`;
      const resp = await queryDoh(host, 'A');
      if (!resp) {
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed: false,
          code: null,
          weight: rbl.weight,
          status: 'error',
        };
      }
      // Status 3 = NXDOMAIN (definitively not listed)
      if (resp.Status === 3) {
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed: false,
          code: null,
          weight: rbl.weight,
          status: 'ok',
        };
      }
      // Status 0 = NOERROR
      if (resp.Status === 0) {
        const aRecords = (resp.Answer ?? [])
          .filter((a) => a.type === 1 && typeof a.data === 'string')
          .map((a) => a.data!);
        const result = classifyDnsblAnswers(rbl.zone, aRecords);
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed: result.listed,
          code: result.listed ? result.code : null,
          weight: rbl.weight,
          status: result.status,
        };
      }
      return {
        zone: rbl.zone,
        name: rbl.name,
        listed: false,
        code: null,
        weight: rbl.weight,
        status: 'error',
      };
    })
  );

  return {
    checked: entries.filter((e) => (e.status ?? 'ok') === 'ok').length,
    listedCount: entries.filter((e) => e.listed).length,
    entries,
  };
}

export async function probeRdnsDoh(ip: string): Promise<string | null> {
  if (getIpVersion(ip) !== 4) return null;
  const revName = `${reverseIpv4(ip)}.in-addr.arpa`;
  const resp = await queryDoh(revName, 'PTR');
  const ptr = resp?.Answer?.find((a) => a.type === 12 && typeof a.data === 'string')?.data;
  return ptr ? ptr.replace(/\.$/, '') : null;
}
