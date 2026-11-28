export interface CountryMeta {
  zh: string;
  en: string;
  flag: string;
  langs: string[];
}

export const COUNTRY_MAP: Record<string, CountryMeta> = {
  CN: { zh: '中国', en: 'China', flag: '🇨🇳', langs: ['zh'] },
  HK: { zh: '中国香港', en: 'Hong Kong', flag: '🇭🇰', langs: ['zh', 'en'] },
  TW: { zh: '中国台湾', en: 'Taiwan', flag: '🇹🇼', langs: ['zh'] },
  MO: { zh: '中国澳门', en: 'Macau', flag: '🇲🇴', langs: ['zh', 'pt'] },
  US: { zh: '美国', en: 'United States', flag: '🇺🇸', langs: ['en'] },
  CA: { zh: '加拿大', en: 'Canada', flag: '🇨🇦', langs: ['en', 'fr'] },
  JP: { zh: '日本', en: 'Japan', flag: '🇯🇵', langs: ['ja'] },
  KR: { zh: '韩国', en: 'South Korea', flag: '🇰🇷', langs: ['ko'] },
  SG: { zh: '新加坡', en: 'Singapore', flag: '🇸🇬', langs: ['en', 'zh', 'ms'] },
  GB: { zh: '英国', en: 'United Kingdom', flag: '🇬🇧', langs: ['en'] },
  DE: { zh: '德国', en: 'Germany', flag: '🇩🇪', langs: ['de'] },
  FR: { zh: '法国', en: 'France', flag: '🇫🇷', langs: ['fr'] },
  NL: { zh: '荷兰', en: 'Netherlands', flag: '🇳🇱', langs: ['nl'] },
  AU: { zh: '澳大利亚', en: 'Australia', flag: '🇦🇺', langs: ['en'] },
  NZ: { zh: '新西兰', en: 'New Zealand', flag: '🇳🇿', langs: ['en'] },
  CH: { zh: '瑞士', en: 'Switzerland', flag: '🇨🇭', langs: ['de', 'fr', 'it'] },
  SE: { zh: '瑞典', en: 'Sweden', flag: '🇸🇪', langs: ['sv'] },
  NO: { zh: '挪威', en: 'Norway', flag: '🇳🇴', langs: ['no', 'nb'] },
  FI: { zh: '芬兰', en: 'Finland', flag: '🇫🇮', langs: ['fi'] },
  RU: { zh: '俄罗斯', en: 'Russia', flag: '🇷🇺', langs: ['ru'] },
  IN: { zh: '印度', en: 'India', flag: '🇮🇳', langs: ['en', 'hi'] },
  BR: { zh: '巴西', en: 'Brazil', flag: '🇧🇷', langs: ['pt'] },
  MX: { zh: '墨西哥', en: 'Mexico', flag: '🇲🇽', langs: ['es'] },
  TR: { zh: '土耳其', en: 'Turkey', flag: '🇹🇷', langs: ['tr'] },
  MY: { zh: '马来西亚', en: 'Malaysia', flag: '🇲🇾', langs: ['ms', 'en', 'zh'] },
  TH: { zh: '泰国', en: 'Thailand', flag: '🇹🇭', langs: ['th'] },
  VN: { zh: '越南', en: 'Vietnam', flag: '🇻🇳', langs: ['vi'] },
  PH: { zh: '菲律宾', en: 'Philippines', flag: '🇵🇭', langs: ['en', 'tl'] },
  ID: { zh: '印度尼西亚', en: 'Indonesia', flag: '🇮🇩', langs: ['id'] },
  IT: { zh: '意大利', en: 'Italy', flag: '🇮🇹', langs: ['it'] },
  ES: { zh: '西班牙', en: 'Spain', flag: '🇪🇸', langs: ['es'] },
  PL: { zh: '波兰', en: 'Poland', flag: '🇵🇱', langs: ['pl'] },
  IE: { zh: '爱尔兰', en: 'Ireland', flag: '🇮🇪', langs: ['en'] },
  LU: { zh: '卢森堡', en: 'Luxembourg', flag: '🇱🇺', langs: ['fr', 'de'] },
  AE: { zh: '阿联酋', en: 'UAE', flag: '🇦🇪', langs: ['ar', 'en'] },
  ZA: { zh: '南非', en: 'South Africa', flag: '🇿🇦', langs: ['en'] },
  AR: { zh: '阿根廷', en: 'Argentina', flag: '🇦🇷', langs: ['es'] },
  CL: { zh: '智利', en: 'Chile', flag: '🇨🇱', langs: ['es'] },
  UA: { zh: '乌克兰', en: 'Ukraine', flag: '🇺🇦', langs: ['uk'] },
  RO: { zh: '罗马尼亚', en: 'Romania', flag: '🇷🇴', langs: ['ro'] },
  AT: { zh: '奥地利', en: 'Austria', flag: '🇦🇹', langs: ['de'] },
  BE: { zh: '比利时', en: 'Belgium', flag: '🇧🇪', langs: ['nl', 'fr'] },
  DK: { zh: '丹麦', en: 'Denmark', flag: '🇩🇰', langs: ['da'] },
  CZ: { zh: '捷克', en: 'Czechia', flag: '🇨🇿', langs: ['cs'] },
  PT: { zh: '葡萄牙', en: 'Portugal', flag: '🇵🇹', langs: ['pt'] },
  IL: { zh: '以色列', en: 'Israel', flag: '🇮🇱', langs: ['he'] },
};

export type UiLang = 'zh' | 'en';

let enRegionNames: Intl.DisplayNames | null = null;
let zhRegionNames: Intl.DisplayNames | null = null;

function getRegionDisplayName(code: string, lang: UiLang): string | null {
  if (typeof Intl === 'undefined' || typeof Intl.DisplayNames !== 'function') return null;
  try {
    if (lang === 'en') {
      enRegionNames ??= new Intl.DisplayNames(['en'], { type: 'region' });
      const res = enRegionNames.of(code);
      return res && res !== code ? res : null;
    }
    zhRegionNames ??= new Intl.DisplayNames(['zh-CN'], { type: 'region' });
    const res = zhRegionNames.of(code);
    return res && res !== code ? res : null;
  } catch {
    return null;
  }
}

export function countryName(
  code: string | null | undefined,
  lang: UiLang = 'zh',
  fallback = '-'
): string {
  if (!code) return fallback;
  const upper = code.toUpperCase().trim();
  const meta = COUNTRY_MAP[upper];
  if (meta) return lang === 'en' ? meta.en : meta.zh;
  const intlName = getRegionDisplayName(upper, lang);
  if (intlName) return intlName;
  return fallback !== '-' ? fallback : upper;
}

export function countryNameZh(code: string | null | undefined, fallback = '-'): string {
  return countryName(code, 'zh', fallback);
}

export function countryFlag(code: string | null | undefined): string {
  if (!code) return '🌐';
  const upper = code.toUpperCase().trim();
  if (COUNTRY_MAP[upper]) return COUNTRY_MAP[upper].flag;
  if (/^[A-Z]{2}$/.test(upper)) {
    return String.fromCodePoint(...[...upper].map((c) => 0x1f1e6 + c.charCodeAt(0) - 65));
  }
  return '🌐';
}

export function expectedLangsForCountry(code: string | null | undefined): string[] {
  if (!code) return [];
  return COUNTRY_MAP[code.toUpperCase().trim()]?.langs ?? [];
}
