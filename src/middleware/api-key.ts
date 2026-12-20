import { Request, Response, NextFunction } from 'express';
import { query } from '../db/client';
import { hashToken } from '../utils/crypto';
import { logger } from '../utils/logger';
import { env } from '../config/env';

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

function isAllowedConsoleOrigin(origin: string): boolean {
  try {
    const parsed = new URL(origin);
    const appOrigin = new URL(env.APP_BASE_URL).origin;
    return (
      parsed.origin === appOrigin ||
      parsed.hostname === 'localhost' ||
      parsed.hostname === '127.0.0.1'
    );
  } catch {
    return false;
  }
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

export async function apiKeyMiddleware(req: Request, res: Response, next: NextFunction) {
  // Handle CORS preflight OPTIONS requests immediately
  if (req.method === 'OPTIONS') {
    const origin = req.header('Origin') || '*';
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-api-key');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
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

  const apiKey =
    req.header('x-api-key') ||
    (req.query['x-api-key'] as string) ||
    (req.query['apiKey'] as string) ||
    (req.query['api_key'] as string);
  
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

    const origin = req.header('Origin');
    if (origin) {
      const isAllowed =
        client.allowed_origins.includes('*') ||
        client.allowed_origins.includes(origin) ||
        origin.includes('localhost') ||
        origin.includes('127.0.0.1') ||
        origin.includes('onrender.com');

      if (isAllowed) {
        res.setHeader('Access-Control-Allow-Origin', origin);
        res.setHeader('Access-Control-Allow-Credentials', 'true');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, x-api-key');
        res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
      }
    }
    
    next();
  } catch (error) {
    return handleMiddlewareError(error, req, res, 'API key verification error');
  }
}

export async function consoleAuthMiddleware(req: Request, res: Response, next: NextFunction) {
  const origin = req.header('Origin');
  if (req.method === 'OPTIONS') {
    if (origin && isAllowedConsoleOrigin(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
    }
    return res.status(204).end();
  }

  if (origin && !isAllowedConsoleOrigin(origin)) {
    return res.status(403).json({ error: 'Origin not allowed for console endpoint' });
  }

  if (origin) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Access-Control-Allow-Credentials', 'true');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, PATCH, DELETE, OPTIONS');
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
