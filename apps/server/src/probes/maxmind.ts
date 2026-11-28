import fs from 'node:fs';
import maxmind, { type AsnResponse, type CityResponse, type Reader } from 'maxmind';
import { config } from '../config.ts';

let cityReader: Reader<CityResponse> | null = null;
let asnReader: Reader<AsnResponse> | null = null;
let initialized = false;

export async function initMaxMind(): Promise<{ cityLoaded: boolean; asnLoaded: boolean }> {
  if (initialized) {
    return { cityLoaded: Boolean(cityReader), asnLoaded: Boolean(asnReader) };
  }
  initialized = true;

  if (fs.existsSync(config.geoipCityMmdb)) {
    try {
      cityReader = await maxmind.open<CityResponse>(config.geoipCityMmdb);
    } catch {
      cityReader = null;
    }
  }

  if (fs.existsSync(config.geoipAsnMmdb)) {
    try {
      asnReader = await maxmind.open<AsnResponse>(config.geoipAsnMmdb);
    } catch {
      asnReader = null;
    }
  }

  return { cityLoaded: Boolean(cityReader), asnLoaded: Boolean(asnReader) };
}

export interface LocalMaxMindResult {
  ok: boolean;
  countryCode: string | null;
  country: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  timezone: string | null;
  asn: string | null;
  org: string | null;
}

export function lookupMaxMind(ip: string): LocalMaxMindResult {
  if (!cityReader && !asnReader) {
    return {
      ok: false,
      countryCode: null,
      country: null,
      region: null,
      city: null,
      latitude: null,
      longitude: null,
      timezone: null,
      asn: null,
      org: null,
    };
  }

  const city = cityReader?.get(ip);
  const asn = asnReader?.get(ip);

  return {
    ok: Boolean(city || asn),
    countryCode: city?.country?.iso_code ?? null,
    country: city?.country?.names?.['zh-CN'] ?? city?.country?.names?.en ?? null,
    region: city?.subdivisions?.[0]?.names?.['zh-CN'] ?? city?.subdivisions?.[0]?.names?.en ?? null,
    city: city?.city?.names?.['zh-CN'] ?? city?.city?.names?.en ?? null,
    latitude: city?.location?.latitude ?? null,
    longitude: city?.location?.longitude ?? null,
    timezone: city?.location?.time_zone ?? null,
    asn: asn?.autonomous_system_number ? `AS${asn.autonomous_system_number}` : null,
    org: asn?.autonomous_system_organization ?? null,
  };
}
