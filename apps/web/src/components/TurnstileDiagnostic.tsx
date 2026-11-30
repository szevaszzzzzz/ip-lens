import { useEffect, useRef, useState } from 'react';
import { TURNSTILE_ACTION, type TurnstileResult } from '@ip-lens/shared';
import { useI18n } from '../lib/i18n';

interface Turnstile {
  render(container: HTMLElement, options: {
    sitekey: string;
    action: string;
    appearance: 'interaction-only';
    execution: 'execute';
    size: 'compact' | 'flexible';
    retry: 'never';
    'refresh-expired': 'never';
    'refresh-timeout': 'never';
    'response-field': false;
    callback: (token: string) => void;
    'before-interactive-callback': () => void;
    'error-callback': (code: string) => true;
    'expired-callback': () => void;
    'timeout-callback': () => void;
    'unsupported-callback': () => void;
  }): string;
  execute(widgetId: string): void;
  remove(widgetId: string): void;
}

let scriptRequest: Promise<Turnstile> | undefined;

function loadTurnstile(): Promise<Turnstile> {
  if (scriptRequest) return scriptRequest;
  scriptRequest = new Promise<Turnstile>((resolve, reject) => {
    const script = document.createElement('script');
    const timer = window.setTimeout(fail, 8000);
    function fail() {
      window.clearTimeout(timer);
      script.remove();
      reject(new Error('Turnstile unavailable'));
    }
    script.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';
    script.async = true;
    script.onload = () => {
      const turnstile = (window as Window & { turnstile?: Turnstile }).turnstile;
      if (!turnstile) return fail();
      window.clearTimeout(timer);
      resolve(turnstile);
    };
    script.onerror = fail;
    document.head.append(script);
  }).catch((error: unknown) => {
    scriptRequest = undefined;
    throw error;
  });
  return scriptRequest;
}

type Status = TurnstileResult['status'] | 'checking' | 'interaction' | 'expired';

export function TurnstileDiagnostic({ siteKey }: { siteKey: string }) {
  const { lang } = useI18n();
  const containerRef = useRef<HTMLDivElement>(null);
  const [status, setStatus] = useState<Status>('checking');

  useEffect(() => {
    const container = containerRef.current;
    if (!container) return;
    const controller = new AbortController();
    let widgetId: string | undefined;
    let sdk: Turnstile | undefined;
    let submitted = false;
    let finished = false;
    const timer = window.setTimeout(() => finish('unavailable'), 14_000);
    function finish(result: Status) {
      if (controller.signal.aborted || finished) return;
      finished = true;
      window.clearTimeout(timer);
      setStatus(result);
    }

    void loadTurnstile().then((turnstile) => {
      if (controller.signal.aborted || finished) return;
      sdk = turnstile;
      widgetId = turnstile.render(container, {
        sitekey: siteKey,
        action: TURNSTILE_ACTION,
        appearance: 'interaction-only',
        execution: 'execute',
        size: container.clientWidth < 300 ? 'compact' : 'flexible',
        retry: 'never',
        'refresh-expired': 'never',
        'refresh-timeout': 'never',
        'response-field': false,
        'before-interactive-callback': () => {
          if (controller.signal.aborted || finished || submitted) return;
          window.clearTimeout(timer);
          setStatus('interaction');
        },
        callback: (token) => {
          if (controller.signal.aborted || finished || submitted) return;
          submitted = true;
          window.clearTimeout(timer);
          setStatus('checking');
          void fetch('/api/environment/turnstile', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ token }),
            signal: AbortSignal.any([controller.signal, AbortSignal.timeout(6000)]),
          })
            .then(async (response) => {
              if (!response.ok) return finish('unavailable');
              const result: TurnstileResult = await response.json();
              finish(result.status === 'passed' || result.status === 'failed' ? result.status : 'unavailable');
            })
            .catch(() => finish('unavailable'));
        },
        'error-callback': (code) => {
          if (!submitted) finish(code.startsWith('600') ? 'failed' : 'unavailable');
          return true;
        },
        'expired-callback': () => { if (!submitted) finish('expired'); },
        'timeout-callback': () => { if (!submitted) finish('expired'); },
        'unsupported-callback': () => finish('unavailable'),
      });
      if (!finished) turnstile.execute(widgetId);
    }).catch(() => finish('unavailable'));

    return () => {
      controller.abort();
      window.clearTimeout(timer);
      if (widgetId) sdk?.remove(widgetId);
    };
  }, [siteKey]);

  const labels: Record<Status, [string, string]> = {
    checking: ['检测中…', 'Checking…'],
    interaction: ['需要完成验证', 'Complete the challenge'],
    passed: ['已通过', 'Passed'],
    failed: ['未通过', 'Failed'],
    unavailable: ['暂不可用', 'Unavailable'],
    expired: ['验证超时', 'Timed out'],
  };
  const pending = status === 'checking' || status === 'interaction';

  return (
    <div className="grid grid-cols-[minmax(0,2fr)_minmax(0,3fr)] gap-x-3 px-4 py-2.5">
      <dt className="text-neutral-500">Turnstile</dt>
      <dd className={`text-right font-mono ${status === 'passed' ? 'text-emerald-700' : 'text-neutral-700'}`} aria-live="polite">
        {labels[status][lang === 'zh' ? 0 : 1]}
      </dd>
      <dd ref={containerRef} hidden={!pending} className={`col-span-2 min-w-0 ${status === 'interaction' ? 'mt-2' : ''}`} />
    </div>
  );
}
