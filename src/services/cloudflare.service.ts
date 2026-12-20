import { env } from '../config/env';
import { logger } from '../utils/logger';

function extractHostname(originOrUrl: string): string | null {
  const trimmed = originOrUrl.trim();
  if (!trimmed || trimmed === '*') return null;
  try {
    return new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`).hostname.toLowerCase();
  } catch {
    return null;
  }
}

/**
 * Optionally syncs explicit allowed_origins hostnames to the Cloudflare Turnstile widget
 * via Cloudflare's official REST API when CLOUDFLARE_API_TOKEN & CLOUDFLARE_ACCOUNT_ID are set.
 * When unset, Amygdala's hosted /verify-bot popup handles Turnstile on any domain automatically.
 */
export async function syncTurnstileDomains(allowedOrigins: string[]): Promise<void> {
  if (!env.CLOUDFLARE_API_TOKEN || !env.CLOUDFLARE_ACCOUNT_ID || !env.TURNSTILE_SITE_KEY) {
    return;
  }

  const hostnames = Array.from(
    new Set(
      allowedOrigins
        .map(extractHostname)
        .filter((h): h is string => !!h && h !== 'localhost' && h !== '127.0.0.1')
    )
  );
  if (hostnames.length === 0) return;

  const endpoint = `https://api.cloudflare.com/client/v4/accounts/${env.CLOUDFLARE_ACCOUNT_ID}/challenges/widgets/${env.TURNSTILE_SITE_KEY}`;
  const headers = {
    Authorization: `Bearer ${env.CLOUDFLARE_API_TOKEN}`,
    'Content-Type': 'application/json',
  };

  try {
    const getRes = await fetch(endpoint, { headers });
    if (!getRes.ok) {
      logger.warn({ status: getRes.status }, 'Could not read Cloudflare Turnstile widget for domain sync');
      return;
    }
    const getBody: any = await getRes.json();
    const existing: string[] = Array.isArray(getBody?.result?.domains) ? getBody.result.domains : [];
    const merged = Array.from(new Set([...existing, ...hostnames]));

    if (merged.length === existing.length) return;

    const putRes = await fetch(endpoint, {
      method: 'PUT',
      headers,
      body: JSON.stringify({
        name: getBody.result.name || 'Amygdala',
        mode: getBody.result.mode || 'managed',
        domains: merged,
      }),
    });

    if (!putRes.ok) {
      logger.warn({ status: putRes.status }, 'Cloudflare Turnstile domain sync returned non-OK status');
    } else {
      logger.info({ added: hostnames }, 'Synced allowed origin domains to Cloudflare Turnstile widget');
    }
  } catch (err) {
    logger.warn({ err }, 'Cloudflare Turnstile domain sync skipped due to network/API error');
  }
}
