import fs from 'node:fs';
import maxmind, { type AsnResponse, type CityResponse, type Reader } from 'maxmind';
import { config } from '../config.ts';

let cityReader: Reader<CityResponse> | null = null;
let asnReader: Reader<AsnResponse> | null = null;
let localSourceLabel = 'MaxMind (本地)';
let initialized = false;

export async function initMaxMind(): Promise<{
  cityLoaded: boolean;
  asnLoaded: boolean;
  sourceLabel: string;
}> {
  if (initialized) {
    return {
      cityLoaded: Boolean(cityReader),
      asnLoaded: Boolean(asnReader),
      sourceLabel: localSourceLabel,
    };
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

  const dbType =
    cityReader?.metadata?.databaseType ?? asnReader?.metadata?.databaseType ?? '';
  if (/dbip/i.test(dbType)) {
    localSourceLabel = 'DB-IP Lite (本地)';
  } else {
    localSourceLabel = 'MaxMind (本地)';
  }

  return {
    cityLoaded: Boolean(cityReader),
    asnLoaded: Boolean(asnReader),
    sourceLabel: localSourceLabel,
  };
}

export interface LocalMaxMindResult {
  ok: boolean;
  sourceLabel: string;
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
      sourceLabel: localSourceLabel,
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
    sourceLabel: localSourceLabel,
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
