export interface OriginPolicyOptions {
  appOrigin?: string;
  allowDevLocalhost?: boolean;
}

export function parseHttpOrigin(raw?: string | null): string | null {
  if (!raw || typeof raw !== 'string') return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
    if (parsed.username || parsed.password) return null;
    return parsed.origin.toLowerCase();
  } catch {
    return null;
  }
}

export function isLocalhostOrigin(normalizedOrigin: string): boolean {
  try {
    const parsed = new URL(normalizedOrigin);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') &&
      (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '[::1]')
    );
  } catch {
    return false;
  }
}

function normalizeAllowedOrigins(allowedOrigins: string[] = []): Set<string> {
  const set = new Set<string>();
  for (const entry of allowedOrigins) {
    const trimmed = String(entry || '').trim();
    if (!trimmed || trimmed === '*') continue;
    const parsed = parseHttpOrigin(trimmed);
    if (parsed) set.add(parsed);
  }
  return set;
}

export function isExactOriginAllowed(
  rawOrigin: string | null | undefined,
  allowedOrigins: string[] = [],
  opts: OriginPolicyOptions = {}
): boolean {
  const origin = parseHttpOrigin(rawOrigin);
  if (!origin) return false;

  const appOrigin = parseHttpOrigin(opts.appOrigin);
  if (appOrigin && origin === appOrigin) return true;

  const allowedSet = normalizeAllowedOrigins(allowedOrigins);
  if (allowedSet.has(origin)) return true;

  if (opts.allowDevLocalhost && isLocalhostOrigin(origin)) return true;
  return false;
}

/**
 * Strict redirect URI origin validation:
 * - Requires http: or https: URL (rejects javascript:, data:, etc.)
 * - Rejects wildcards '*' — redirects MUST match an explicit origin entry, APP_BASE_URL,
 *   or exact localhost/127.0.0.1 in non-production environments only.
 * - Never performs substring or suffix matching (.includes('localhost'), .endsWith('.onrender.com')).
 */
export function isRedirectOriginAllowed(
  rawRedirectUri: string | null | undefined,
  allowedOrigins: string[] = [],
  opts: OriginPolicyOptions = {}
): boolean {
  const origin = parseHttpOrigin(rawRedirectUri);
  if (!origin) return false;
  return isExactOriginAllowed(origin, allowedOrigins, opts);
}

export function shouldAllowDevLocalhost(): boolean {
  return process.env.NODE_ENV !== 'production';
}
