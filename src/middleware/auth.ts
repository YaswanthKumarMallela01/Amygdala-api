import { Request, Response, NextFunction, RequestHandler } from 'express';
import { verifyAccessToken } from '../services/jwt.service';
import { query } from '../db/client';
import { isSessionRevokedInRedis, getUserTokensRevokedAfter } from '../services/redis.service';
import {
  getUserOrEmailBlockStatus,
  sendBlockedResponse,
  SESSION_REVOKED_CODE,
  SESSION_REVOKED_MESSAGE,
} from '../services/block.service';
import { logger } from '../utils/logger';

export const authMiddleware: RequestHandler = async (req: Request, res: Response, next: NextFunction) => {
  const authHeader = req.header('Authorization');

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  const token = authHeader.split(' ')[1];
  let decoded;

  try {
    decoded = verifyAccessToken(token);
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }

  try {
    const iatMs = typeof decoded.iat === 'number' ? decoded.iat * 1000 : 0;

    // Authoritative DB check FIRST for existence & block status so blocked users
    // always receive 403 USER_BLOCKED_BY_AMYGDALA instead of a generic 401.
    let userRow: any = null;
    try {
      const userRes = await query(
        'SELECT id, email, client_id, is_blocked, blocked_reason, tokens_revoked_at FROM users WHERE id = $1',
        [decoded.sub]
      );
      if (userRes.rows.length === 0) {
        return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
      }
      userRow = userRes.rows[0];
    } catch (err: any) {
      if (err?.code === '42703') {
        const fallbackRes = await query('SELECT id, email, client_id FROM users WHERE id = $1', [decoded.sub]);
        if (fallbackRes.rows.length === 0) {
          return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
        }
        userRow = fallbackRes.rows[0];
      } else {
        throw err;
      }
    }

    // Enforce blocking on both integrated API projects and Amygdala console
    const blockStatus = userRow.is_blocked
      ? { blocked: true, reason: userRow.blocked_reason || null, scope: 'tenant' as const }
      : await getUserOrEmailBlockStatus({
          email: userRow.email,
          clientId: req.apiClient?.id ?? userRow.client_id ?? null,
        });
    if (blockStatus.blocked) {
      return sendBlockedResponse(res, blockStatus.reason);
    }

    // Fast-path Redis revocation checks
    if (decoded.sid && (await isSessionRevokedInRedis(decoded.sid))) {
      return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
    }
    const redisRevokedAfter = await getUserTokensRevokedAfter(decoded.sub);
    if (redisRevokedAfter && iatMs && iatMs <= redisRevokedAfter) {
      return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
    }

    // Enforce user-level revocation timestamp (covers legacy sessions without sid & blocks)
    if (userRow.tokens_revoked_at && iatMs) {
      const revokedMs = new Date(userRow.tokens_revoked_at).getTime();
      if (iatMs <= revokedMs) {
        return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
      }
    }

    // Enforce session-level revocation & absolute expiry (when JWT carries sid = refresh token family_id)
    if (decoded.sid) {
      let sessRow: any = null;
      try {
        const sessRes = await query(
          'SELECT id, status, expires_at FROM tenant_login_sessions WHERE family_id = $1 LIMIT 1',
          [decoded.sid]
        );
        sessRow = sessRes.rows[0] || null;
      } catch (err: any) {
        if (err?.code === '42703') {
          const sessRes = await query(
            'SELECT id, status FROM tenant_login_sessions WHERE family_id = $1 LIMIT 1',
            [decoded.sid]
          );
          sessRow = sessRes.rows[0] || null;
        } else {
          throw err;
        }
      }

      if (sessRow) {
        if (sessRow.status === 'revoked') {
          return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
        }
        if (
          sessRow.status === 'expired' ||
          (sessRow.expires_at && new Date(sessRow.expires_at).getTime() <= Date.now())
        ) {
          if (sessRow.status === 'active') {
            await query("UPDATE tenant_login_sessions SET status = 'expired' WHERE id = $1", [sessRow.id]);
            await query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [decoded.sid]);
          }
          return res.status(401).json({
            error: 'Your session has expired. Please sign in again.',
            code: SESSION_REVOKED_CODE,
          });
        }
      }

      const rtRes = await query(
        `SELECT COUNT(*)::int AS total,
                COUNT(*) FILTER (WHERE revoked = false AND expires_at > now())::int AS active
         FROM refresh_tokens
         WHERE family_id = $1`,
        [decoded.sid]
      );
      const total = rtRes.rows[0]?.total ?? 0;
      const active = rtRes.rows[0]?.active ?? 0;
      if (total > 0 && active === 0) {
        return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
      }
    }

    req.user = {
      sub: decoded.sub,
      email: decoded.email,
      name: decoded.name,
      mfa_verified: decoded.mfa_verified,
      sid: decoded.sid,
    };
    next();
  } catch (error) {
    logger.error({ err: error }, 'Auth middleware verification error');
    return res.status(500).json({ error: 'Internal server error' });
  }
};
