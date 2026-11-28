declare module 'dns-packet' {
  export interface Question {
    type: string;
    name: string;
    class?: string;
  }

  export interface Answer {
    type: string;
    class?: string;
    name: string;
    ttl?: number;
    data: string | Buffer | string[];
  }

  export interface Packet {
    type?: 'query' | 'response';
    id?: number;
    flags?: number;
    questions?: Question[];
    answers?: Answer[];
  }

  export const AUTHORITATIVE_ANSWER: number;
  export function decode(buf: Buffer): Packet;
  export function encode(packet: Packet): Buffer;

  const dnsPacket: {
    AUTHORITATIVE_ANSWER: number;
    decode: typeof decode;
    encode: typeof encode;
  };
  export default dnsPacket;
}
