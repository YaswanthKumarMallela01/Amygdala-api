import { query } from '../db/client';
import { logger } from '../utils/logger';
import { markSessionRevoked } from './redis.service';

export const DEFAULT_SESSION_TTL_MINUTES = 2880; // 2 days
export const MIN_SESSION_TTL_MINUTES = 1;
export const MAX_SESSION_TTL_MINUTES = 525600; // 365 days

function isMissingSchemaError(err: any): boolean {
  return err?.code === '42P01' || err?.code === '42703';
}

export function clampSessionTtlMinutes(raw: any): number {
  const n = Number(raw);
  if (!Number.isFinite(n) || n <= 0) return DEFAULT_SESSION_TTL_MINUTES;
  return Math.max(MIN_SESSION_TTL_MINUTES, Math.min(MAX_SESSION_TTL_MINUTES, Math.round(n)));
}

export function formatSessionTtlLabel(minutes: number): string {
  const m = clampSessionTtlMinutes(minutes);
  if (m % 1440 === 0) {
    const d = m / 1440;
    return `${d} ${d === 1 ? 'day' : 'days'}`;
  }
  if (m % 60 === 0) {
    const h = m / 60;
    return `${h} ${h === 1 ? 'hour' : 'hours'}`;
  }
  return `${m} ${m === 1 ? 'minute' : 'minutes'}`;
}

export async function ensureSessionPolicySchema(): Promise<void> {
  await query('ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS session_ttl_minutes INTEGER NOT NULL DEFAULT 2880');
  await query('ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_mfa BOOLEAN NOT NULL DEFAULT true');
  await query('ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ');
  await query('ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS revoke_reason TEXT');
}

export async function getClientSessionTtlMinutes(clientId?: string | null): Promise<number> {
  if (!clientId) return DEFAULT_SESSION_TTL_MINUTES;
  try {
    const res = await query('SELECT session_ttl_minutes FROM api_clients WHERE id = $1', [clientId]);
    if (res.rows.length === 0) return DEFAULT_SESSION_TTL_MINUTES;
    return clampSessionTtlMinutes(res.rows[0].session_ttl_minutes);
  } catch (err) {
    if (isMissingSchemaError(err)) return DEFAULT_SESSION_TTL_MINUTES;
    logger.warn({ err, clientId }, 'Failed to read session_ttl_minutes; using default');
    return DEFAULT_SESSION_TTL_MINUTES;
  }
}

/**
 * Marks any older active sessions for the same user + same device string in this project
 * as expired (superseded by the new login) and revokes their refresh token families.
 */
export async function supersedePreviousDeviceSessions(params: {
  clientId: string | null;
  userId: string;
  deviceInfo?: string | null;
  excludeSessionId?: string;
}): Promise<number> {
  const { clientId, userId, deviceInfo, excludeSessionId } = params;
  const normalizedDevice = (deviceInfo || '').trim();
  try {
    const scopeClause = clientId ? 'client_id = $1' : 'client_id IS NULL';
    const baseParams: any[] = clientId ? [clientId, userId, normalizedDevice] : [userId, normalizedDevice];
    const uidIdx = clientId ? 2 : 1;
    const devIdx = clientId ? 3 : 2;
    const exClause = excludeSessionId ? ` AND id <> $${devIdx + 1}` : '';
    if (excludeSessionId) baseParams.push(excludeSessionId);

    const res = await query(
      `UPDATE tenant_login_sessions
       SET status = 'expired', revoke_reason = 'superseded'
       WHERE ${scopeClause}
         AND user_id = $${uidIdx}
         AND status = 'active'
         AND COALESCE(TRIM(device_info), '') = $${devIdx}${exClause}
       RETURNING id, family_id`,
      baseParams
    );

    const familyIds: string[] = res.rows.map((r: any) => r.family_id).filter(Boolean);
    for (const fam of familyIds) {
      await query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [fam]);
      await markSessionRevoked(fam);
    }
    return res.rows.length;
  } catch (err) {
    if (isMissingSchemaError(err)) return 0;
    logger.warn({ err, clientId, userId }, 'Could not supersede previous device sessions');
    return 0;
  }
}

/**
 * Sweeps a project (or platform pool when clientId is null) to:
 * 1) Expire any active session whose expires_at (or logged_in_at + session_ttl_minutes) has passed.
 * 2) Collapse duplicate older active sessions for the same (user_id, device_info), keeping only the newest login active.
 */
export async function expireStaleSessions(clientId: string | null): Promise<number> {
  try {
    const ttlMinutes = await getClientSessionTtlMinutes(clientId);
    const scopeClause = clientId ? 'client_id = $1' : 'client_id IS NULL';
    let totalExpired = 0;

    // 1. Time-based expiry
    try {
      const expiredRes = clientId
        ? await query(
            `UPDATE tenant_login_sessions
             SET status = 'expired', revoke_reason = 'expired'
             WHERE client_id = $1
               AND status = 'active'
               AND COALESCE(expires_at, logged_in_at + make_interval(mins => $2)) <= now()
             RETURNING id, family_id`,
            [clientId, ttlMinutes]
          )
        : await query(
            `UPDATE tenant_login_sessions
             SET status = 'expired', revoke_reason = 'expired'
             WHERE client_id IS NULL
               AND status = 'active'
               AND COALESCE(expires_at, logged_in_at + make_interval(mins => $1)) <= now()
             RETURNING id, family_id`,
            [ttlMinutes]
          );
      totalExpired += expiredRes.rows.length;
      for (const row of expiredRes.rows) {
        if (row.family_id) {
          await query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [row.family_id]);
          await markSessionRevoked(row.family_id);
        }
      }
    } catch (err) {
      if (!isMissingSchemaError(err)) throw err;
    }

    // 2. Deduplicate older active logins from the exact same user + device string
    const dupeRes = await query(
      `WITH ranked AS (
         SELECT id, family_id,
                ROW_NUMBER() OVER (
                  PARTITION BY user_id, COALESCE(TRIM(device_info), '')
                  ORDER BY logged_in_at DESC, id DESC
                ) AS rn
         FROM tenant_login_sessions
         WHERE ${scopeClause} AND status = 'active'
       )
       UPDATE tenant_login_sessions s
       SET status = 'expired', revoke_reason = 'superseded'
       FROM ranked r
       WHERE s.id = r.id AND r.rn > 1
       RETURNING s.id, s.family_id`,
      clientId ? [clientId] : []
    );
    totalExpired += dupeRes.rows.length;
    for (const row of dupeRes.rows) {
      if (row.family_id) {
        await query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [row.family_id]);
        await markSessionRevoked(row.family_id);
      }
    }

    return totalExpired;
  } catch (err) {
    if (isMissingSchemaError(err)) return 0;
    logger.warn({ err, clientId }, 'Error sweeping stale sessions');
    return 0;
  }
}

export async function createTenantLoginSession(params: {
  clientId: string | null;
  userId: string;
  userEmail: string;
  userName?: string | null;
  ipAddress?: string | null;
  deviceInfo?: string | null;
  familyId: string;
  ttlMinutes: number;
}): Promise<Date> {
  const { clientId, userId, userEmail, userName, ipAddress, deviceInfo, familyId, ttlMinutes } = params;
  const expiresAt = new Date(Date.now() + clampSessionTtlMinutes(ttlMinutes) * 60_000);

  // Mark any older active login from this same user + device as expired (superseded)
  await supersedePreviousDeviceSessions({ clientId, userId, deviceInfo });

  try {
    await query(
      `INSERT INTO tenant_login_sessions (client_id, user_id, user_email, user_name, ip_address, device_info, family_id, expires_at)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [clientId || null, userId, userEmail, userName || null, ipAddress || null, deviceInfo || null, familyId, expiresAt]
    );
  } catch (err: any) {
    // Self-heal if migration 010 (DROP NOT NULL on client_id) had not run yet in Docker
    if (err?.code === '23502' && !clientId) {
      try {
        await query('ALTER TABLE tenant_login_sessions ALTER COLUMN client_id DROP NOT NULL');
        await query(
          `INSERT INTO tenant_login_sessions (client_id, user_id, user_email, user_name, ip_address, device_info, family_id, expires_at)
           VALUES (NULL, $1, $2, $3, $4, $5, $6, $7)`,
          [userId, userEmail, userName || null, ipAddress || null, deviceInfo || null, familyId, expiresAt]
        );
        return expiresAt;
      } catch (retryErr) {
        logger.warn({ err: retryErr, userId }, 'Could not record platform session after self-heal retry');
        return expiresAt;
      }
    }
    if (!isMissingSchemaError(err)) {
      logger.warn({ err, clientId, userId }, 'Could not record login session; allowing sign-in to proceed');
      return expiresAt;
    }
    if (clientId) {
      try {
        await query(
          `INSERT INTO tenant_login_sessions (client_id, user_id, user_email, user_name, ip_address, device_info, family_id)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [clientId, userId, userEmail, userName || null, ipAddress || null, deviceInfo || null, familyId]
        );
      } catch (fallbackErr) {
        logger.warn({ err: fallbackErr, clientId, userId }, 'Fallback login session insert failed');
      }
    }
  }

  return expiresAt;
}
