import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import {
  ISP_CATEGORY_LABEL,
  ISP_CATEGORY_LABEL_EN,
  RISK_LEVEL_LABEL,
  RISK_LEVEL_LABEL_EN,
  type AiReasonCode,
  type AiStabilityStatus,
  type DeveloperVerdict,
  type IspCategory,
  type RiskLevel,
  type ServiceUnlockItem,
  type UiLang,
} from '@ip-lens/shared';

const STORAGE_KEY = 'ip-lens-lang';

function detectInitialLang(): UiLang {
  if (typeof window === 'undefined') return 'zh';
  const saved = window.localStorage.getItem(STORAGE_KEY);
  if (saved === 'zh' || saved === 'en') return saved;
  return navigator.language.toLowerCase().startsWith('zh') ? 'zh' : 'en';
}

interface I18nContextValue {
  lang: UiLang;
  setLang: (next: UiLang) => void;
  toggleLang: () => void;
}

const I18nContext = createContext<I18nContextValue>({
  lang: 'zh',
  setLang: () => undefined,
  toggleLang: () => undefined,
});

export function LanguageProvider({ children }: { children: ReactNode }) {
  const [lang, setLangState] = useState<UiLang>(detectInitialLang);

  const setLang = (next: UiLang) => {
    setLangState(next);
    if (typeof window !== 'undefined') {
      window.localStorage.setItem(STORAGE_KEY, next);
    }
  };

  const toggleLang = () => setLang(lang === 'zh' ? 'en' : 'zh');

  useEffect(() => {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.title =
      lang === 'zh'
        ? 'ip-lens. · IP 质量与 AI 访问风险检测'
        : 'ip-lens. · Know everything about any IP';
  }, [lang]);

  return (
    <I18nContext.Provider value={{ lang, setLang, toggleLang }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n(): I18nContextValue {
  return useContext(I18nContext);
}

export function getIspCategoryLabel(cat: IspCategory, lang: UiLang): string {
  return lang === 'en' ? ISP_CATEGORY_LABEL_EN[cat] : ISP_CATEGORY_LABEL[cat];
}

export function getRiskLevelLabel(level: RiskLevel, lang: UiLang): string {
  return lang === 'en' ? RISK_LEVEL_LABEL_EN[level] : RISK_LEVEL_LABEL[level];
}

export function getIpKindLabel(kind: DeveloperVerdict['ipKind'], lang: UiLang): string {
  const map: Record<DeveloperVerdict['ipKind'], { zh: string; en: string }> = {
    residential: { zh: '家宽住宅', en: 'Residential' },
    mobile: { zh: '移动网络', en: 'Mobile' },
    business: { zh: '商业 / 机构', en: 'Business / Org' },
    datacenter: { zh: '机房 IDC', en: 'Datacenter' },
    proxy_vpn: { zh: 'VPN / 代理', en: 'VPN / Proxy' },
    unknown: { zh: '未知类型', en: 'Unknown' },
  };
  return map[kind][lang];
}

export function getAiStatusLabel(status: AiStabilityStatus, lang: UiLang): string {
  if (lang === 'en') {
    if (status === 'stable') return 'NO FLAGS';
    if (status === 'caution') return 'CHECK';
    return 'RESTRICTED';
  }
  if (status === 'stable') return '未见异常';
  if (status === 'caution') return '需核实';
  return '地区受限';
}

export function getAiOverallHeadline(overall: AiStabilityStatus, lang: UiLang): string {
  if (lang === 'en') {
    if (overall === 'stable') return 'No access risk flags found';
    if (overall === 'blocked') return 'Region restricted for all three services';
    return 'Check the flags for each service';
  }
  if (overall === 'stable') return '未发现明显访问风险';
  if (overall === 'blocked') return '三项服务均有地区限制';
  return '部分服务需核实访问条件';
}

export function getAiReasonLabel(code: AiReasonCode, lang: UiLang): string {
  const map: Record<AiReasonCode, { zh: string; en: string }> = {
    unsupported_region: { zh: '地区未获支持', en: 'Region not supported' },
    supported_region: { zh: '地区受支持', en: 'Supported region' },
    unknown_region: { zh: '出口地区未知', en: 'Unknown region' },
    workspace_only: { zh: '仅限 Workspace', en: 'Workspace only' },
    region_exceptions: { zh: '部分地区受限', en: 'Regional exceptions' },
    probe_inconclusive: { zh: '网页探测未确认', en: 'Inconclusive probe' },
    probe_blocked: { zh: '实测已屏蔽', en: 'Probe blocked' },
    tor_exit: { zh: 'Tor 出口拦截', en: 'Tor exit' },
    proxy_vpn: { zh: '代理 / VPN 标记', en: 'Proxy / VPN' },
    abuse_or_dnsbl: { zh: '滥用或黑名单', en: 'Abuse / DNSBL' },
    geo_drift_restricted: { zh: '定位结果跨支持区', en: 'Conflicting region support' },
    geo_drift: { zh: '多源定位漂移', en: 'Geo drift' },
    single_source_alert: { zh: '单源风控预警', en: 'Single alert' },
    datacenter_strict: { zh: '机房 IP', en: 'Datacenter IP' },
    datacenter_moderate: { zh: '机房 IP', en: 'Datacenter IP' },
    webrtc_leak: { zh: 'WebRTC 泄露', en: 'WebRTC leak' },
    unreachable: { zh: '网页探测不可达', en: 'Page unreachable' },
    clean_residential: { zh: '干净家宽', en: 'Clean ISP' },
    clean_datacenter: { zh: '纯净机房可用', en: 'Clean DC' },
    clean_network: { zh: '纯净网络', en: 'Clean IP' },
  };
  return map[code][lang];
}

export function formatGeoSourceName(source: string, lang: UiLang): string {
  if (lang === 'zh') return source;
  return source.replace('(本地)', '(Local)');
}

export function formatServiceUnlockDetail(item: ServiceUnlockItem, lang: UiLang): string {
  if (item.status === 'reachable') {
    const suffix = item.latencyMs === null ? '' : ` · ${item.latencyMs}ms`;
    return lang === 'en' ? `Reachable${suffix}` : `连通${suffix}`;
  }
  if (item.mode === 'client_latency') {
    return lang === 'en' ? 'Timeout' : '不可达 / 超时';
  }
  if (item.status === 'unlocked') {
    const suffix = item.region ? ` · ${item.region}` : '';
    return lang === 'en' ? `Unlocked${suffix}` : `解锁${suffix}`;
  }
  if (item.status === 'originals_only') {
    return lang === 'en' ? 'Originals only' : '仅自制剧';
  }
  if (item.status === 'blocked') {
    return lang === 'en' ? 'Blocked' : '屏蔽';
  }
  if (item.status === 'unreachable') {
    return lang === 'en' ? 'Unreachable' : '不可达';
  }
  return lang === 'en' ? 'Unknown' : '未知';
}

export function localizeStreamError(
  err: { code?: string; message: string; ip?: string },
  lang: UiLang
): string {
  if (err.code === 'private_ip') {
    return lang === 'en'
      ? `Private / reserved IP detected${err.ip ? ` (${err.ip})` : ''}. Enter a public IP to continue.`
      : `检测到内网 / 保留地址${err.ip ? ` (${err.ip})` : ''}，请输入公网 IP。`;
  }
  if (err.code === 'invalid_ip') {
    return lang === 'en' ? 'Invalid IPv4 or IPv6 address.' : '无效的 IPv4 或 IPv6 地址。';
  }
  if (err.code === 'stream_error') {
    return lang === 'en' ? 'Probe stream disconnected. Please retry.' : '探测连接中断，请点击刷新重试。';
  }
  return err.message;
}
