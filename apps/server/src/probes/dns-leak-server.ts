import dgram from 'node:dgram';
import dnsPacket, { type Answer } from 'dns-packet';
import type { FastifyBaseLogger } from 'fastify';
import type { AppDatabase } from '../db/store.ts';
import { normalizeIp } from '../utils/ip.ts';

export interface DnsLeakServerHandle {
  close: () => Promise<void>;
}

/**
 * In-process minimal authoritative DNS server (UDP) for self-hosted DNS leak tests.
 * Expects NS delegation: `*.dns.yourdomain.com` -> this server's UDP port.
 * Extracts `<token>` from `<token>.<baseDomain>` and records the recursive resolver's source IP.
 */
export function startDnsLeakServer(options: {
  port: number;
  baseDomain: string;
  db: AppDatabase;
  logger: FastifyBaseLogger;
}): Promise<DnsLeakServerHandle> {
  return new Promise((resolve, reject) => {
    const socket = dgram.createSocket('udp4');
    const suffix = `.${options.baseDomain.toLowerCase()}`;

    socket.on('error', (err) => {
      options.logger.error({ err }, 'DNS leak UDP server error');
      reject(err);
    });

    socket.on('message', (msg, rinfo) => {
      try {
        const query = dnsPacket.decode(msg);
        const question = query.questions?.[0];
        if (!question?.name) return;

        const qname = question.name.toLowerCase().replace(/\.$/, '');
        const resolverIp = normalizeIp(rinfo.address);

        if (qname.endsWith(suffix)) {
          const prefix = qname.slice(0, -suffix.length);
          const labels = prefix.split('.').filter(Boolean);
          const token = labels[labels.length - 1];
          if (token && /^[a-z0-9-]{6,40}$/.test(token)) {
            options.db.recordDnsLeakHit(token, resolverIp, qname);
          }
        }

        const answers: Answer[] = [];
        if (question.type === 'A') {
          answers.push({
            type: 'A',
            class: 'IN',
            name: question.name,
            ttl: 1,
            data: '127.0.0.1',
          });
        } else if (question.type === 'TXT') {
          answers.push({
            type: 'TXT',
            class: 'IN',
            name: question.name,
            ttl: 1,
            data: resolverIp,
          });
        }

        const response = dnsPacket.encode({
          type: 'response',
          id: query.id ?? 0,
          flags: dnsPacket.AUTHORITATIVE_ANSWER,
          questions: query.questions,
          answers,
        });

        socket.send(response, rinfo.port, rinfo.address);
      } catch {
        // Ignore malformed packets
      }
    });

    socket.bind(options.port, '0.0.0.0', () => {
      options.logger.info(
        { port: options.port, domain: options.baseDomain },
        'Authoritative DNS leak listener started'
      );
      resolve({
        close: () =>
          new Promise<void>((res) => {
            socket.close(() => res());
          }),
      });
    });
  });
}
