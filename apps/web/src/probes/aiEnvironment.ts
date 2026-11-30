import { assessAiEnvironment, type AiEnvironmentAssessment, type AiEnvironmentSignals } from '@ip-lens/shared';

function findChineseFonts(): string[] | null {
  const ctx = document.createElement('canvas').getContext('2d');
  if (!ctx) return null;
  const sample = 'MmWwIi1 汉字测试體國語，。';
  const fallbackFonts = ['monospace', 'serif', 'sans-serif'];
  const baselines = fallbackFonts.map((fallback) => {
    ctx.font = `48px ${fallback}`;
    return ctx.measureText(sample).width;
  });
  return [
    'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', 'Source Han Sans SC',
    'Hiragino Sans GB', 'SimHei', 'STHeiti', 'STSong',
  ].filter((font) => fallbackFonts.some((fallback, index) => {
    ctx.font = `48px "${font}", ${fallback}`;
    return Math.abs(ctx.measureText(sample).width - (baselines[index] ?? 0)) > 0.01;
  }));
}

export function probeAiEnvironment(): AiEnvironmentAssessment {
  const { timeZone, locale } = Intl.DateTimeFormat().resolvedOptions();
  const ua = navigator.userAgent;
  const emojiPlatform: AiEnvironmentSignals['emojiPlatform'] = /Android/i.test(ua) ? 'android'
    : /Macintosh|iPhone|iPad|iPod/i.test(ua) ? 'apple'
      : /Windows/i.test(ua) ? 'windows' : 'unknown';
  return assessAiEnvironment({
    timezone: timeZone,
    locale,
    languages: navigator.languages.length ? [...navigator.languages] : [navigator.language].filter(Boolean),
    fonts: findChineseFonts(),
    offsetMinutes: -new Date().getTimezoneOffset(),
    emojiPlatform,
  });
}
