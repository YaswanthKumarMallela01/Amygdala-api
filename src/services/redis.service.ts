import Redis from 'ioredis';
import { env } from '../config/env';
import { logger } from '../utils/logger';

export const redis = new Redis(env.REDIS_URL, {
  ...(env.REDIS_URL.startsWith('rediss://') ? { tls: {} } : {}),
  maxRetriesPerRequest: 3
});

redis.on('error', (err) => {
  logger.error({ err }, 'Redis connection error');
});

export async function getFailedLoginAttempts(key: string): Promise<number> {
  const val = await redis.get(key);
  return val ? parseInt(val, 10) : 0;
}

export async function incrementFailedLoginAttempts(key: string): Promise<void> {
  const pipeline = redis.pipeline();
  pipeline.incr(key);
  pipeline.expire(key, 900); // 15 mins
  await pipeline.exec();
}

export interface OAuthStateData {
  codeVerifier: string;
  clientId?: string | null;
  redirectUri?: string | null;
}

export async function storeOAuthState(
  state: string,
  data: string | OAuthStateData,
  ttl: number = 600
): Promise<void> {
  const value = typeof data === 'string' ? JSON.stringify({ codeVerifier: data }) : JSON.stringify(data);
  await redis.set(`oauth_state:${state}`, value, 'EX', ttl);
}

export async function getOAuthState(state: string): Promise<OAuthStateData | null> {
  const val = await redis.get(`oauth_state:${state}`);
  if (!val) return null;
  try {
    const parsed = JSON.parse(val);
    if (typeof parsed === 'string') {
      return { codeVerifier: parsed };
    }
    return parsed;
  } catch {
    return { codeVerifier: val };
  }
}

export async function getOAuthCodeVerifier(state: string): Promise<string | null> {
  const stateData = await getOAuthState(state);
  return stateData ? stateData.codeVerifier : null;
}

export async function deleteOAuthState(state: string): Promise<void> {
  await redis.del(`oauth_state:${state}`);
}

/**
 * Atomically reads and deletes an OAuth state entry (single-use via Redis GETDEL).
 */
export async function consumeOAuthState(state: string): Promise<OAuthStateData | null> {
  const key = `oauth_state:${state}`;
  let val: string | null = null;
  try {
    val = await redis.getdel(key);
  } catch {
    // Fallback Lua script for older Redis (< 6.2) ensuring strict atomicity
    const res = await redis.eval(
      "local v = redis.call('GET', KEYS[1]); if v then redis.call('DEL', KEYS[1]); end; return v;",
      1,
      key
    );
    val = typeof res === 'string' ? res : null;
  }
  if (!val) return null;
  try {
    const parsed = JSON.parse(val);
    if (typeof parsed === 'string') return { codeVerifier: parsed };
    return parsed;
  } catch {
    return { codeVerifier: val };
  }
}

const REVOCATION_TTL_SECONDS = 20 * 60; // Exceeds 15m access token TTL

export async function markSessionRevoked(familyId: string): Promise<void> {
  try {
    await redis.set(`revoked_session:${familyId}`, '1', 'EX', REVOCATION_TTL_SECONDS);
  } catch (err) {
    logger.warn({ err, familyId }, 'Could not cache revoked session in Redis (DB remains authoritative)');
  }
}

export async function isSessionRevokedInRedis(familyId: string): Promise<boolean> {
  try {
    const val = await redis.get(`revoked_session:${familyId}`);
    return val === '1';
  } catch {
    return false;
  }
}

export async function markUserTokensRevoked(userId: string, revokedAtMs: number = Date.now()): Promise<void> {
  try {
    await redis.set(`revoked_user_after:${userId}`, String(revokedAtMs), 'EX', REVOCATION_TTL_SECONDS);
  } catch (err) {
    logger.warn({ err, userId }, 'Could not cache user token revocation in Redis (DB remains authoritative)');
  }
}

export async function getUserTokensRevokedAfter(userId: string): Promise<number | null> {
  try {
    const val = await redis.get(`revoked_user_after:${userId}`);
    return val ? parseInt(val, 10) : null;
  } catch {
    return null;
  }
}

const MFA_ATTEMPT_TTL_SECONDS = 15 * 60;

export async function getMfaAttempts(userId: string): Promise<number> {
  try {
    const val = await redis.get(`mfa_attempts:${userId}`);
    return val ? parseInt(val, 10) : 0;
  } catch {
    return 0;
  }
}

export async function incrementMfaAttempts(userId: string): Promise<number> {
  try {
    const key = `mfa_attempts:${userId}`;
    const pipeline = redis.pipeline();
    pipeline.incr(key);
    pipeline.expire(key, MFA_ATTEMPT_TTL_SECONDS);
    const res = await pipeline.exec();
    const count = Number(res?.[0]?.[1] ?? 1);
    return Number.isFinite(count) ? count : 1;
  } catch {
    return 1;
  }
}

export async function clearMfaAttempts(userId: string): Promise<void> {
  try {
    await redis.del(`mfa_attempts:${userId}`);
  } catch {
    // Non-fatal
  }
}


