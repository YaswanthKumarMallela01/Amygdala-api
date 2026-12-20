import { env } from '../config/env';
import { logger } from '../utils/logger';

// Cloudflare's official test secret key that always passes verification (local dev only)
const TURNSTILE_TEST_SECRET = '1x0000000000000000000000000000000AA';
const SITEVERIFY_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify';
const SITEVERIFY_TIMEOUT_MS = 10000;

export interface TurnstileVerificationResult {
  success: boolean;
  errorCodes: string[];
  hostname?: string;
  action?: string;
  mode: 'production' | 'test';
  message: string;
}

export function formatTurnstileErrorMessage(errorCodes: string[]): string {
  if (errorCodes.includes('missing-input-response')) {
    return 'Turnstile verification failed: missing verification token. Please complete the security check and try again.';
  }
  if (errorCodes.includes('timeout-or-duplicate')) {
    return 'Turnstile verification failed: verification token expired or was already used. Please verify again.';
  }
  if (errorCodes.includes('invalid-input-response')) {
    return 'Turnstile verification failed: invalid verification token. Please verify again.';
  }
  if (errorCodes.includes('invalid-input-secret') || errorCodes.includes('missing-input-secret')) {
    return 'Turnstile verification failed: server Turnstile configuration error.';
  }
  if (errorCodes.includes('bad-request')) {
    return 'Turnstile verification failed: malformed verification request.';
  }
  if (
    errorCodes.includes('network-error') ||
    errorCodes.includes('internal-error') ||
    errorCodes.includes('http-error')
  ) {
    return 'Turnstile verification failed: unable to reach Cloudflare verification service. Please try again.';
  }
  return 'Turnstile verification failed. Please complete the security check and try again.';
}

/**
 * Verifies a Cloudflare Turnstile token against Cloudflare's siteverify endpoint.
 * Intentionally omits `remoteip` so client apps calling via backend/serverless proxies
 * (e.g. Cloudflare Pages Functions) do not fail due to browser IP vs. proxy egress IP mismatch.
 */
export async function verifyTurnstileTokenDetailed(token: string): Promise<TurnstileVerificationResult> {
  const isProd = process.env.NODE_ENV === 'production';
  const mode: 'production' | 'test' = isProd ? 'production' : 'test';
  const trimmedToken = typeof token === 'string' ? token.trim() : '';

  if (!trimmedToken) {
    const errorCodes = ['missing-input-response'];
    logger.warn({ success: false, errorCodes, mode }, 'Turnstile siteverify skipped: empty token');
    return {
      success: false,
      errorCodes,
      mode,
      message: formatTurnstileErrorMessage(errorCodes),
    };
  }

  const secretKey = isProd ? env.TURNSTILE_SECRET_KEY : TURNSTILE_TEST_SECRET;
  if (!secretKey) {
    const errorCodes = ['missing-input-secret'];
    logger.error({ success: false, errorCodes, mode }, 'Turnstile siteverify misconfigured: missing secret key');
    return {
      success: false,
      errorCodes,
      mode,
      message: formatTurnstileErrorMessage(errorCodes),
    };
  }

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), SITEVERIFY_TIMEOUT_MS);

  try {
    const body = new URLSearchParams();
    body.append('secret', secretKey);
    body.append('response', trimmedToken);
    // Do NOT send remoteip: Turnstile is solved on the user's browser IP at /verify-bot,
    // while client apps frequently proxy /v1/auth/signup and /v1/auth/login server-side.

    const response = await fetch(SITEVERIFY_URL, {
      method: 'POST',
      body,
      signal: controller.signal,
    });

    if (!response.ok) {
      const errorCodes = ['http-error'];
      logger.warn(
        { success: false, status: response.status, errorCodes, mode, tokenLength: trimmedToken.length },
        'Turnstile siteverify returned non-OK HTTP status'
      );
      return {
        success: false,
        errorCodes,
        mode,
        message: formatTurnstileErrorMessage(errorCodes),
      };
    }

    const data: any = await response.json();
    const success = !!data?.success;
    const errorCodes: string[] = Array.isArray(data?.['error-codes']) ? data['error-codes'] : [];
    const hostname = typeof data?.hostname === 'string' ? data.hostname : undefined;
    const action = typeof data?.action === 'string' ? data.action : undefined;

    const logPayload = {
      success,
      errorCodes,
      hostname,
      action,
      mode,
      tokenLength: trimmedToken.length,
    };

    if (success) {
      logger.info(logPayload, 'Turnstile siteverify result');
    } else {
      logger.warn(logPayload, 'Turnstile siteverify failed');
    }

    return {
      success,
      errorCodes,
      hostname,
      action,
      mode,
      message: success ? 'ok' : formatTurnstileErrorMessage(errorCodes),
    };
  } catch (error: any) {
    const errorCodes = [error?.name === 'AbortError' ? 'internal-error' : 'network-error'];
    logger.error(
      { err: error, errorCodes, mode, tokenLength: trimmedToken.length },
      'Turnstile siteverify request failed'
    );
    return {
      success: false,
      errorCodes,
      mode,
      message: formatTurnstileErrorMessage(errorCodes),
    };
  } finally {
    clearTimeout(timeout);
  }
}

export async function verifyTurnstileToken(token: string, _remoteIp?: string): Promise<boolean> {
  const result = await verifyTurnstileTokenDetailed(token);
  return result.success;
}

