import { Response } from 'express';
import { query } from '../db/client';
import { logger } from '../utils/logger';
import { env } from '../config/env';

export const USER_BLOCKED_MESSAGE = 'This user has been blocked by Amygdala.';
export const USER_BLOCKED_CODE = 'USER_BLOCKED_BY_AMYGDALA';
export const SESSION_REVOKED_MESSAGE = 'Your session was revoked by Amygdala. Please sign in again.';
export const SESSION_SUPERSEDED_MESSAGE = 'You signed in again on this device, replacing this session. Please sign in again.';
export const SESSION_EXPIRED_MESSAGE = 'Your session has expired based on this project\'s session policy. Please sign in again.';
export const SESSION_REVOKED_CODE = 'SESSION_REVOKED';

export function getSessionRevokedMessage(status?: string | null, revokeReason?: string | null): string {
  if (revokeReason === 'superseded') return SESSION_SUPERSEDED_MESSAGE;
  if (revokeReason === 'expired' || status === 'expired') return SESSION_EXPIRED_MESSAGE;
  return SESSION_REVOKED_MESSAGE;
}

export interface BlockStatus {
  blocked: boolean;
  reason: string | null;
  scope: 'tenant' | 'global' | null;
}

function isMissingSchemaError(err: any): boolean {
  return err?.code === '42P01' || err?.code === '42703';
}

export async function getUserOrEmailBlockStatus(params: {
  userId?: string | null;
  email?: string | null;
  clientId?: string | null;
}): Promise<BlockStatus> {
  const { userId, email, clientId } = params;

  try {
    if (userId) {
      const userRes = await query(
        'SELECT is_blocked, blocked_reason, email, client_id FROM users WHERE id = $1',
        [userId]
      );
      if (userRes.rows.length > 0) {
        const u = userRes.rows[0];
        if (u.is_blocked) {
          return {
            blocked: true,
            reason: u.blocked_reason || null,
            scope: 'tenant',
          };
        }
        const effectiveEmail = email || u.email;
        const effectiveClientId = clientId !== undefined ? clientId : u.client_id;
        if (effectiveEmail) {
          const emailBlock = await getBlockedEmailStatus(effectiveEmail, effectiveClientId);
          if (emailBlock.blocked) return emailBlock;
        }
        return { blocked: false, reason: null, scope: null };
      }
    }

    if (email) {
      return await getBlockedEmailStatus(email, clientId ?? null);
    }
  } catch (err) {
    if (isMissingSchemaError(err)) {
      logger.warn({ err }, 'Blocking schema not yet migrated; skipping block check');
      return { blocked: false, reason: null, scope: null };
    }
    throw err;
  }

  return { blocked: false, reason: null, scope: null };
}

async function getBlockedEmailStatus(email: string, clientId?: string | null): Promise<BlockStatus> {
  try {
    const res = clientId
      ? await query(
          `SELECT scope, reason
           FROM blocked_emails
           WHERE LOWER(email) = LOWER($1)
             AND (scope = 'global' OR (scope = 'tenant' AND client_id = $2))
           ORDER BY CASE WHEN scope = 'global' THEN 0 ELSE 1 END
           LIMIT 1`,
          [email.trim(), clientId]
        )
      : await query(
          `SELECT scope, reason
           FROM blocked_emails
           WHERE LOWER(email) = LOWER($1)
             AND (scope = 'global' OR (scope = 'tenant' AND client_id IS NULL))
           ORDER BY CASE WHEN scope = 'global' THEN 0 ELSE 1 END
           LIMIT 1`,
          [email.trim()]
        );

    if (res.rows.length > 0) {
      return {
        blocked: true,
        reason: res.rows[0].reason || null,
        scope: res.rows[0].scope === 'global' ? 'global' : 'tenant',
      };
    }
  } catch (err) {
    if (isMissingSchemaError(err)) {
      return { blocked: false, reason: null, scope: null };
    }
    throw err;
  }
  return { blocked: false, reason: null, scope: null };
}

export function formatBlockedMessage(reason?: string | null): string {
  const cleanReason = typeof reason === 'string' ? reason.trim() : '';
  return cleanReason ? `${USER_BLOCKED_MESSAGE} Reason: ${cleanReason}` : USER_BLOCKED_MESSAGE;
}

export function sendBlockedResponse(res: Response, reason?: string | null): Response {
  const message = formatBlockedMessage(reason);
  return res.status(403).json({
    error: message,
    code: USER_BLOCKED_CODE,
    blockedBy: 'Amygdala',
    reason: reason || null,
  });
}

export function sendBlockedOAuthRedirect(res: Response, redirectUri?: string | null, reason?: string | null): void {
  const baseTarget = (redirectUri || `${env.APP_BASE_URL.replace(/\/$/, '')}/`).trim();
  const separator = baseTarget.includes('#') ? '&' : '#';
  const message = formatBlockedMessage(reason);
  res.redirect(
    `${baseTarget}${separator}auth_error=${encodeURIComponent(message)}&error_code=${encodeURIComponent(USER_BLOCKED_CODE)}`
  );
}

export async function ensureBlockingSchema(): Promise<void> {
  await query('ALTER TABLE users ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT false');
  await query('ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ');
  await query('ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_reason TEXT');
  await query('ALTER TABLE users ADD COLUMN IF NOT EXISTS tokens_revoked_at TIMESTAMPTZ');
  await query(`
    CREATE TABLE IF NOT EXISTS blocked_emails (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      email TEXT NOT NULL,
      client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
      scope TEXT NOT NULL DEFAULT 'tenant' CHECK (scope IN ('tenant', 'global')),
      reason TEXT,
      blocked_by UUID REFERENCES users(id) ON DELETE SET NULL,
      blocked_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);
  await query(`
    CREATE UNIQUE INDEX IF NOT EXISTS idx_blocked_emails_unique
    ON blocked_emails (LOWER(email), COALESCE(client_id, '00000000-0000-0000-0000-000000000000'), scope)
  `);
  await query('ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS family_id UUID');
}
