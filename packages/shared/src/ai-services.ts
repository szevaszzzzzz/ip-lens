import { normalizeGeminiRegion } from './gemini-region.ts';
import type { AiServiceId, AiServiceStability } from './schemas.ts';

export const CHATGPT_REGION_TRACE_URL = 'https://chatgpt.com/cdn-cgi/trace';

type AiServicePage = {
  id: AiServiceId;
  name: AiServiceStability['name'];
  url: string;
  regionUrl?: string;
};

export const CHATGPT_WEB_PAGE = {
  id: 'chatgpt', name: 'ChatGPT', url: 'https://chatgpt.com/', regionUrl: CHATGPT_REGION_TRACE_URL,
} as const satisfies AiServicePage;

export const AI_SERVICE_PAGES = [
  { id: 'claude', name: 'Claude', url: 'https://claude.ai/login', regionUrl: 'https://claude.ai/cdn-cgi/trace' },
  { id: 'gemini', name: 'Gemini', url: 'https://gemini.google.com/', regionUrl: undefined },
  { id: 'codex', name: 'Codex', url: 'https://chatgpt.com/codex/', regionUrl: CHATGPT_REGION_TRACE_URL },
] as const satisfies readonly AiServicePage[];

export const AI_SUMMARY_PAGES = [AI_SERVICE_PAGES[0], CHATGPT_WEB_PAGE, AI_SERVICE_PAGES[1]] as const;

// Official region lists checked on 2026-11-29.
const supportedRegions = {
  // https://www.anthropic.com/legal/supported-regions
  // Includes territories and dependencies of supported countries.
  claude: new Set([
    'AD AE AG AI AL AM AO AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI',
    'BJ BL BM BN BO BQ BR BS BT BV BW BZ CA CC CD CF CG CH CI CL CM CO',
    'CR CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FK FM',
    'FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HM',
    'HN HR HT HU ID IE IL IM IN IO IQ IS IT JE JM JO JP KE KG KH KI KM',
    'KN KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG',
    'MH MK ML MN MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL',
    'NO NP NR NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO',
    'RS RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SZ',
    'TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ',
    'VA VC VG VI VN VU WF WS YT ZA ZM ZW',
  ].join(' ').split(' ')),
  // https://support.google.com/gemini/answer/13575153?hl=en
  gemini: new Set([
    'AD AE AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH',
    'BI BJ BL BM BN BO BQ BR BS BT BW BZ CA CC CD CF CG CH CI CK CL CM',
    'CN CO CR CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI',
    'FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU',
    'GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IS IT JE JM JO JP KE',
    'KG KH KI KM KN KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC',
    'MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA',
    'NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR',
    'PS PT PW PY QA RE RO RS RW SA SB SC SD SE SG SH SI SJ SK SL SM SN',
    'SO SR SS ST SV SX SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW',
    'TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW',
  ].join(' ').split(' ')),
  // https://help.openai.com/en/articles/7947663-chatgpt-and-openai-api-supported-countries-and-territories
  // Codex signed in with ChatGPT.
  codex: new Set([
    'AD AE AF AG AL AM AO AR AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ',
    'BL BM BN BO BR BS BT BW BZ CA CD CF CG CH CI CL CM CO CR CV CY CZ',
    'DE DJ DK DM DO DZ EC EE EG ER ES ET FI FJ FM FO FR GA GB GD GE GF',
    'GH GL GM GN GP GQ GR GT GW GY HN HR HT HU ID IE IL IN IQ IS IT JM',
    'JO JP KE KG KH KI KM KN KR KW KY KZ LA LB LC LI LK LR LS LT LU LV',
    'LY MA MC MD ME MF MG MH MK ML MM MN MQ MR MT MU MV MW MX MY MZ NA',
    'NC NE NG NI NL NO NP NR NZ OM PA PE PF PG PH PK PL PM PS PT PW PY',
    'QA RE RO RS RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST',
    'SV SZ TD TF TG TH TJ TL TM TN TO TR TT TV TW TZ UA UG US UY UZ VA',
    'VC VN VU WF WS YE YT ZA ZM ZW',
  ].join(' ').split(' ')),
};

const knownRegions = new Set([
  ...supportedRegions.claude,
  ...supportedRegions.gemini,
  ...supportedRegions.codex,
  // ISO 3166-1 countries absent from all three lists.
  'BY', 'CU', 'IR', 'KP', 'RU', 'SY',
]);

function normalizeAiProbeRegion(region: string | null | undefined): string | null {
  const code = region?.trim().toUpperCase();
  return code && knownRegions.has(code) ? code : null;
}

export function parseAiTraceRegion(trace: string): string | null {
  return normalizeAiProbeRegion(trace.match(/^loc=([A-Z]{2})\r?$/m)?.[1]);
}

export function getAiDetectedRegion(
  id: AiServiceId,
  clientRegion: string | null | undefined,
  activeRegion: string | null | undefined
): string | null {
  if (id === 'gemini') {
    return normalizeGeminiRegion(clientRegion) ?? normalizeGeminiRegion(activeRegion);
  }
  return normalizeAiProbeRegion(clientRegion) ?? normalizeAiProbeRegion(activeRegion);
}

export function getAiRegionAvailability(id: AiServiceId, countryCode: string) {
  if (!knownRegions.has(countryCode)) return 'unknown';
  if (!supportedRegions[id === 'chatgpt' ? 'codex' : id].has(countryCode)) return 'unsupported';
  if (id === 'gemini' && countryCode === 'CN') return 'workspace_only';
  // Country-level geolocation cannot resolve these territorial exceptions.
  if (id !== 'gemini' && countryCode === 'UA') return 'region_exceptions';
  return 'supported';
}
