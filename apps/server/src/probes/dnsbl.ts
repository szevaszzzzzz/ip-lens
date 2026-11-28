import dns from 'node:dns/promises';
import type { DnsblEntry, DnsblSummary } from '@ip-lens/shared';
import { getIpVersion, reverseIpv4 } from '../utils/ip.ts';

interface RblDefinition {
  zone: string;
  name: string;
  weight: number;
}

// Curated active IPv4 DNSBL zones:
// - Removed permanently shut down zones: dnsbl.sorbs.net (2024-06), ix.dnsbl.manitu.net (2025-01)
// - Removed cbl.abuseat.org (already bundled inside zen.spamhaus.org XBL, avoiding double penalty)
// - Added bl.blocklist.de (active fail2ban SSH/web/mail abuse list)
export const IPV4_RBL_LIST: RblDefinition[] = [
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

// Spamhaus PBL codes indicate normal dynamic/residential ISP blocks (not abuse/malware).
const SPAMHAUS_PBL_CODES = new Set(['127.0.0.10', '127.0.0.11']);
// Spamhaus SBL/CSS/XBL/DROP genuine threat codes.
const SPAMHAUS_ABUSE_CODES = new Set([
  '127.0.0.2',
  '127.0.0.3',
  '127.0.0.4',
  '127.0.0.5',
  '127.0.0.6',
  '127.0.0.7',
  '127.0.0.9',
]);

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(Object.assign(new Error('dns_timeout'), { code: 'ETIMEOUT' })), ms);
    promise.then(
      (val) => {
        clearTimeout(timer);
        resolve(val);
      },
      (err) => {
        clearTimeout(timer);
        reject(err);
      }
    );
  });
}

export function classifyDnsblAnswers(
  zone: string,
  answers: string[]
): { listed: boolean; code: string | null; status: 'ok' | 'skipped' } {
  const loopback = answers.filter((a) => a.startsWith('127.'));
  if (loopback.length === 0) {
    return { listed: false, code: null, status: 'ok' };
  }

  // 127.255.255.x signals query refusal / public-resolver block / rate limiting (not an IP listing).
  const queryErrorCode = loopback.find((a) => a.startsWith('127.255.255.'));
  const validCodes = loopback.filter((a) => !a.startsWith('127.255.255.'));
  if (validCodes.length === 0 && queryErrorCode) {
    return { listed: false, code: queryErrorCode, status: 'skipped' };
  }

  if (zone === 'zen.spamhaus.org') {
    const abuseCode = validCodes.find((a) => SPAMHAUS_ABUSE_CODES.has(a));
    if (abuseCode) {
      return { listed: true, code: abuseCode, status: 'ok' };
    }
    // Only PBL policy codes (127.0.0.10 / 127.0.0.11) -> clean residential/end-user IP, not blacklisted
    if (validCodes.every((a) => SPAMHAUS_PBL_CODES.has(a))) {
      return { listed: false, code: null, status: 'ok' };
    }
    return { listed: false, code: null, status: 'ok' };
  }

  // Mailspike bl.mailspike.net lists bad senders as 127.0.0.2 or 127.0.0.10-12
  if (zone === 'bl.mailspike.net') {
    const badCode = validCodes.find((a) =>
      a === '127.0.0.2' || a === '127.0.0.10' || a === '127.0.0.11' || a === '127.0.0.12'
    );
    return badCode
      ? { listed: true, code: badCode, status: 'ok' }
      : { listed: false, code: null, status: 'ok' };
  }

  return { listed: true, code: validCodes[0] ?? null, status: 'ok' };
}

export async function probeDnsbl(ip: string): Promise<DnsblSummary> {
  const version = getIpVersion(ip);
  if (version !== 4) {
    return { checked: 0, listedCount: 0, entries: [] };
  }

  const rev = reverseIpv4(ip);
  const entries = await Promise.all(
    IPV4_RBL_LIST.map(async (rbl): Promise<DnsblEntry> => {
      const host = `${rev}.${rbl.zone}`;
      try {
        const answers = await withTimeout(dns.resolve4(host), 1800);
        const result = classifyDnsblAnswers(rbl.zone, answers);
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed: result.listed,
          code: result.listed ? result.code : null,
          weight: rbl.weight,
          status: result.status,
        };
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        // NXDOMAIN / NODATA definitively means the IP is not listed on this RBL
        const definitivelyClean = code === 'ENOTFOUND' || code === 'ENODATA';
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed: false,
          code: null,
          weight: rbl.weight,
          status: definitivelyClean ? 'ok' : 'error',
        };
      }
    })
  );

  const checked = entries.filter((e) => (e.status ?? 'ok') === 'ok').length;
  const listedCount = entries.filter((e) => e.listed).length;
  return {
    checked,
    listedCount,
    entries,
  };
}

export async function probeRdns(ip: string): Promise<string | null> {
  try {
    const names = await withTimeout(dns.reverse(ip), 1800);
    return names[0] ?? null;
  } catch {
    return null;
  }
}
