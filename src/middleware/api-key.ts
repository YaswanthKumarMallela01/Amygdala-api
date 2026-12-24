import { Request, Response, NextFunction } from 'express';
import { query } from '../db/client';
import { hashToken } from '../utils/crypto';
import { logger } from '../utils/logger';
import { env } from '../config/env';
import { isExactOriginAllowed, parseHttpOrigin, shouldAllowDevLocalhost } from '../utils/origins';

const DB_UNAVAILABLE_CODES = new Set([
  'ENOTFOUND',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EAI_AGAIN',
  'ECONNRESET',
  'XX000',
  '57P01',
  '57P03',
  '08001',
  '08006',
]);

export function isDbUnavailableError(err: any): boolean {
  if (!err) return false;
  if (err.code && DB_UNAVAILABLE_CODES.has(String(err.code))) return true;
  const msg = String(err.message || '').toLowerCase();
  return (
    msg.includes('tenant/user') ||
    msg.includes('connection terminated') ||
    msg.includes('connect econnrefused') ||
    msg.includes('getaddrinfo') ||
    msg.includes('database system is starting')
  );
}

function isBrowserOAuthInit(req: Request): boolean {
  const accept = req.header('accept') || '';
  return (
    req.method === 'GET' &&
    (req.path.includes('/oauth/google') || req.path.includes('/oauth/github')) &&
    !req.path.includes('/callback') &&
    accept.includes('text/html')
  );
}

function isAllowedConsoleOrigin(rawOrigin: string): boolean {
  return isExactOriginAllowed(rawOrigin, [], {
    appOrigin: env.APP_BASE_URL,
    allowDevLocalhost: shouldAllowDevLocalhost(),
  });
}

function handleMiddlewareError(err: any, req: Request, res: Response, context: string) {
  logger.error({ err }, context);
  const dbDown = isDbUnavailableError(err);
  const message = dbDown
    ? 'Authentication database is temporarily unavailable. Please verify DATABASE_URL and ensure the database is active.'
    : 'Internal server error';

  if (isBrowserOAuthInit(req)) {
    const target = `${env.APP_BASE_URL.replace(/\/$/, '')}/#auth_error=${encodeURIComponent(message)}`;
    return res.redirect(target);
  }

  return res.status(dbDown ? 503 : 500).json({ error: message });
}

function applyCorsHeaders(res: Response, origin: string, allowCredentials: boolean, headers: string) {
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Vary', 'Origin');
  if (allowCredentials) {
    res.setHeader('Access-Control-Allow-Credentials', 'true');
  }
  res.setHeader('Access-Control-Allow-Headers', headers);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
}

export async function apiKeyMiddleware(req: Request, res: Response, next: NextFunction) {
  // Handle CORS preflight without blindly reflecting arbitrary origins with credentials
  if (req.method === 'OPTIONS') {
    const reqOrigin = parseHttpOrigin(req.header('Origin'));
    if (reqOrigin && isAllowedConsoleOrigin(reqOrigin)) {
      applyCorsHeaders(res, reqOrigin, true, 'Content-Type, Authorization, x-api-key');
    } else {
      // Non-credentialed preflight: actual request checks per-client allowed_origins precisely
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-api-key');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      res.setHeader('Vary', 'Origin');
    }
    return res.status(204).end();
  }

  // Allow OAuth callbacks and public JWKS endpoint without API key
  if (
    req.path.includes('/oauth/google/callback') ||
    req.path.includes('/oauth/github/callback') ||
    req.path.includes('/.well-known/jwks.json')
  ) {
    return next();
  }

  // Allow query-string API key only on top-level browser GET OAuth initiation redirects
  const allowQueryKey = req.method === 'GET' && (req.path.includes('/oauth/google') || req.path.includes('/oauth/github'));
  const apiKey =
    req.header('x-api-key') ||
    (allowQueryKey
      ? ((req.query['x-api-key'] as string) || (req.query['apiKey'] as string) || (req.query['api_key'] as string))
      : undefined);

  if (!apiKey) {
    return res.status(401).json({ error: 'Missing API key' });
  }

  try {
    const hash = hashToken(apiKey);
    const result = await query('SELECT * FROM api_clients WHERE api_key_hash = $1', [hash]);

    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid API key' });
    }

    const client = result.rows[0];
    req.apiClient = client;

    const rawOrigin = req.header('Origin');
    if (rawOrigin) {
      const normalized = parseHttpOrigin(rawOrigin);
      const exactAllowed = isExactOriginAllowed(normalized, client.allowed_origins || [], {
        appOrigin: env.APP_BASE_URL,
        allowDevLocalhost: shouldAllowDevLocalhost(),
      });
      if (exactAllowed && normalized) {
        applyCorsHeaders(res, normalized, true, 'Content-Type, Authorization, x-api-key');
      } else if (Array.isArray(client.allowed_origins) && client.allowed_origins.includes('*')) {
        // Never combine wildcard CORS with Access-Control-Allow-Credentials: true
        applyCorsHeaders(res, '*', false, 'Content-Type, Authorization, x-api-key');
      }
    }

    next();
  } catch (error) {
    return handleMiddlewareError(error, req, res, 'API key verification error');
  }
}

export async function consoleAuthMiddleware(req: Request, res: Response, next: NextFunction) {
  const rawOrigin = req.header('Origin');
  const rawReferer = req.header('Referer');
  const isStateChanging = req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH' || req.method === 'DELETE';

  if (req.method === 'OPTIONS') {
    const normalized = parseHttpOrigin(rawOrigin);
    if (normalized && isAllowedConsoleOrigin(normalized)) {
      applyCorsHeaders(res, normalized, true, 'Content-Type, Authorization');
    }
    return res.status(204).end();
  }

  if (rawOrigin) {
    const normalized = parseHttpOrigin(rawOrigin);
    if (!normalized || !isAllowedConsoleOrigin(normalized)) {
      return res.status(403).json({ error: 'Origin not allowed for console endpoint', code: 'ORIGIN_NOT_ALLOWED' });
    }
    applyCorsHeaders(res, normalized, true, 'Content-Type, Authorization');
  } else if (isStateChanging && rawReferer) {
    // Reject cross-site state-changing requests sent with a foreign Referer and no Origin header
    const refOrigin = parseHttpOrigin(rawReferer);
    if (!refOrigin || !isAllowedConsoleOrigin(refOrigin)) {
      return res.status(403).json({ error: 'Referer origin not allowed for console endpoint', code: 'ORIGIN_NOT_ALLOWED' });
    }
  }

  // Resolve MASTER_API_KEY strictly server-side so no API key is ever shipped to frontend HTML/JS.
  if (env.MASTER_API_KEY) {
    try {
      const hash = hashToken(env.MASTER_API_KEY);
      const result = await query('SELECT * FROM api_clients WHERE api_key_hash = $1', [hash]);
      if (result.rows.length > 0) {
        req.apiClient = result.rows[0];
      } else {
        logger.warn('Configured MASTER_API_KEY did not match any api_clients record; falling back to master pool');
      }
    } catch (error) {
      return handleMiddlewareError(error, req, res, 'Console auth initialization error');
    }
  }

  next();
}
