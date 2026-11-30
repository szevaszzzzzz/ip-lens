export const AI_ENVIRONMENT_SERVICES = [
  ['claude', 'Claude'],
  ['chatgpt', 'ChatGPT'],
  ['gemini', 'Gemini'],
] as const;

type EnvironmentService = (typeof AI_ENVIRONMENT_SERVICES)[number][0];

export interface AiEnvironmentSignals {
  timezone: string;
  languages: string[];
  fonts: string[] | null;
  locale: string;
  offsetMinutes: number;
  emojiPlatform: 'apple' | 'windows' | 'android' | 'unknown';
}

const weights = {
  timezone: [30, 18, 12],
  languages: [26, 16, 12],
  fonts: [20, 10, 8],
  locale: [16, 10, 6],
  offset: [8, 5, 4],
  emoji: [0, 0, 0],
} as const;

type EnvironmentSignal = keyof typeof weights;

export interface AiEnvironmentAssessment {
  signals: AiEnvironmentSignals;
  points: Record<EnvironmentSignal, readonly number[]>;
  scores: Record<EnvironmentService, number>;
}

export function assessAiEnvironment(signals: AiEnvironmentSignals): AiEnvironmentAssessment {
  const isSimplifiedChinese = (tag: string) => /^zh-(?:cn|hans)(?:-|$)/i.test(tag);
  const timezone = /^(?:Asia\/(?:Shanghai|Urumqi|Chongqing|Harbin|Kashgar)|PRC)$/i.test(signals.timezone);
  const locale = isSimplifiedChinese(signals.locale);
  const primary = isSimplifiedChinese(signals.languages[0] ?? '');
  const secondary = signals.languages.some(isSimplifiedChinese);
  const matchingSettings = timezone || locale || secondary;
  const hits: Record<EnvironmentSignal, number> = {
    timezone: Number(timezone),
    languages: primary ? 1 : secondary ? 0.5 : 0,
    fonts: Number(Boolean(signals.fonts?.length && matchingSettings)),
    locale: Number(locale),
    offset: Number(signals.offsetMinutes === 480 && matchingSettings),
    emoji: 0,
  };
  const points = {
    timezone: weights.timezone.map((weight) => Math.round(weight * hits.timezone)),
    languages: weights.languages.map((weight) => Math.round(weight * hits.languages)),
    fonts: weights.fonts.map((weight) => Math.round(weight * hits.fonts)),
    locale: weights.locale.map((weight) => Math.round(weight * hits.locale)),
    offset: weights.offset.map((weight) => Math.round(weight * hits.offset)),
    emoji: weights.emoji,
  };
  const [claude = 0, chatgpt = 0, gemini = 0] = AI_ENVIRONMENT_SERVICES.map((_, index) =>
    Object.values(points).reduce((total, row) => total + (row[index] ?? 0), 0)
  );
  return { signals, points, scores: { claude, chatgpt, gemini } };
}
