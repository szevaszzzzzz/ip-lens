import dns from 'node:dns/promises';
import type { DnsblEntry, DnsblSummary } from '@ip-lens/shared';
import { getIpVersion, reverseIpv4 } from '../utils/ip.ts';

interface RblDefinition {
  zone: string;
  name: string;
  weight: number;
}

const IPV4_RBL_LIST: RblDefinition[] = [
  { zone: 'zen.spamhaus.org', name: 'Spamhaus ZEN', weight: 30 },
  { zone: 'b.barracudacentral.org', name: 'Barracuda', weight: 25 },
  { zone: 'bl.spamcop.net', name: 'SpamCop', weight: 20 },
  { zone: 'dnsbl.sorbs.net', name: 'SORBS', weight: 15 },
  { zone: 'dnsbl-1.uceprotect.net', name: 'UCEPROTECT L1', weight: 15 },
  { zone: 'psbl.surriel.com', name: 'PSBL', weight: 15 },
  { zone: 'dnsbl.dronebl.org', name: 'DroneBL', weight: 25 },
  { zone: 'cbl.abuseat.org', name: 'Abuseat CBL', weight: 25 },
  { zone: 'all.s5h.net', name: 'S5H', weight: 15 },
  { zone: 'bl.mailspike.net', name: 'Mailspike', weight: 20 },
  { zone: 'rbl.interserver.net', name: 'InterServer', weight: 15 },
  { zone: 'ix.dnsbl.manitu.net', name: 'NiX Spam', weight: 15 },
  { zone: 'ubl.unsubscore.com', name: 'LashBack UBL', weight: 15 },
  { zone: 'truncate.gbudb.net', name: 'GBUdb Truncate', weight: 15 },
  { zone: 'tor.dan.me.uk', name: 'Dan.me.uk Tor', weight: 25 },
  { zone: 'rbl.efnetrbl.org', name: 'EFnet RBL', weight: 15 },
];

async function withTimeout<T>(promise: Promise<T>, ms: number): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('dns_timeout')), ms);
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

function isValidSpamhausReturn(code: string): boolean {
  // Ignore Spamhaus public-resolver rate-limit return codes (127.255.255.x)
  return code.startsWith('127.') && !code.startsWith('127.255.255.');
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
        const first = answers[0] ?? null;
        const listed = first !== null && isValidSpamhausReturn(first);
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed,
          code: listed ? first : null,
          weight: rbl.weight,
        };
      } catch {
        return {
          zone: rbl.zone,
          name: rbl.name,
          listed: false,
          code: null,
          weight: rbl.weight,
        };
      }
    })
  );

  const listedCount = entries.filter((e) => e.listed).length;
  return {
    checked: entries.length,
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
