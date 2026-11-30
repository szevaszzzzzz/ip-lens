import { TURNSTILE_ACTION, type TurnstileResult } from '@ip-lens/shared';

export function getTurnstileConfig(siteKey = '', secret = '', hostnames = '') {
  const allowedHosts = hostnames.toLowerCase().split(',').map((host) => host.trim()).filter(Boolean);
  if (!siteKey.trim() || !secret.trim() || allowedHosts.length === 0) return null;
  return { siteKey: siteKey.trim(), secret: secret.trim(), allowedHosts };
}

export function hasTurnstileToken(body: unknown): body is { token: string } {
  if (!body || typeof body !== 'object' || !('token' in body)) return false;
  return typeof body.token === 'string' && body.token.length <= 2048 && Boolean(body.token.trim());
}

export async function verifyTurnstile(
  token: string,
  config: ReturnType<typeof getTurnstileConfig>,
  request = fetch,
): Promise<TurnstileResult> {
  if (!config) return { status: 'unavailable' };
  try {
    const response = await request('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      body: new URLSearchParams({ secret: config.secret, response: token }),
      signal: AbortSignal.timeout(4500),
      redirect: 'error',
    });
    if (!response.ok) return { status: 'unavailable' };
    const result = await response.json() as {
      success?: boolean;
      action?: string;
      hostname?: string;
      'error-codes'?: string[];
    };
    if (result['error-codes']?.some((code) =>
      ['internal-error', 'invalid-input-secret', 'missing-input-secret'].includes(code)
    )) return { status: 'unavailable' };
    return {
      status: result.success === true && result.action === TURNSTILE_ACTION &&
        config.allowedHosts.includes(result.hostname?.toLowerCase() ?? '') ? 'passed' : 'failed',
    };
  } catch {
    return { status: 'unavailable' };
  }
}
