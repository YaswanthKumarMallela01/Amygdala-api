import { Request, Response, NextFunction, RequestHandler } from 'express';
import { verifyAccessToken, resolveAudience, TOKEN_TYP_ACCESS } from '../services/jwt.service';
import { query } from '../db/client';
import { isSessionRevokedInRedis, getUserTokensRevokedAfter } from '../services/redis.service';
import {
  getUserOrEmailBlockStatus,
  sendBlockedResponse,
  getSessionRevokedMessage,
  SESSION_REVOKED_CODE,
  SESSION_REVOKED_MESSAGE,
} from '../services/block.service';
import { getProjectCustomFields, getMissingRequiredFields, parseCustomDataObject } from '../services/custom-fields.service';
import { logger } from '../utils/logger';

export const authMiddleware: RequestHandler = async (req: Request, res: Response, next: NextFunction) => {
  const authHeader = req.header('Authorization');

  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Invalid or expired token', code: 'SESSION_REVOKED' });
  }

  const token = authHeader.split(' ')[1];
  const expectedClientId = req.apiClient?.id ?? null;
  const expectedAudience = resolveAudience(expectedClientId);
  let decoded;

  try {
    // Strictly enforce RS256, issuer='amygdala', header typ='at+jwt', and tenant-bound aud
    decoded = verifyAccessToken(token, { audience: expectedAudience });
  } catch {
    return res.status(401).json({
      error: 'Invalid or expired token',
      code: 'SESSION_REVOKED',
    });
  }

  // Reject pending challenge tokens (mfa_pending / login_otp / signup_otp / project_otp) on normal routes
  if (decoded.scope || decoded.purpose === 'mfa_pending') {
    return res.status(401).json({ error: 'Invalid or expired token', code: 'SESSION_REVOKED' });
  }

  try {
    const iatMs = typeof decoded.iat === 'number' ? decoded.iat * 1000 : 0;

    // Single indexed PK query loads auth/block fields AND public profile fields for GET /v1/auth/me
    let userRow: any = null;
    try {
      const userRes = await query(
        `SELECT id, email, name, email_verified, (mfa_secret IS NOT NULL) AS mfa_enabled,
                created_at, client_id, is_blocked, blocked_reason, tokens_revoked_at,
                COALESCE(custom_data, '{}'::jsonb) AS custom_data
         FROM users WHERE id = $1`,
        [decoded.sub]
      );
      if (userRes.rows.length === 0) {
        return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
      }
      userRow = userRes.rows[0];
    } catch (err: any) {
      if (err?.code === '42703') {
        const fallbackRes = await query(
          'SELECT id, email, name, email_verified, (mfa_secret IS NOT NULL) AS mfa_enabled, created_at, client_id FROM users WHERE id = $1',
          [decoded.sub]
        );
        if (fallbackRes.rows.length === 0) {
          return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
        }
        userRow = fallbackRes.rows[0];
      } else {
        throw err;
      }
    }

    // Verify the user actually belongs to the calling project / console tenant
    const userClientId = userRow.client_id ?? null;
    if (userClientId !== expectedClientId) {
      return res.status(403).json({
        error: 'Token does not belong to this project.',
        code: 'TENANT_MISMATCH',
      });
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

    // Enforce session-level revocation & absolute expiry with distinct messages
    if (decoded.sid) {
      let sessRow: any = null;
      try {
        const sessRes = await query(
          'SELECT id, status, expires_at, revoke_reason FROM tenant_login_sessions WHERE family_id = $1 LIMIT 1',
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
          return res.status(401).json({
            error: getSessionRevokedMessage(sessRow.status, sessRow.revoke_reason),
            code: SESSION_REVOKED_CODE,
          });
        }
        if (
          sessRow.status === 'expired' ||
          (sessRow.expires_at && new Date(sessRow.expires_at).getTime() <= Date.now())
        ) {
          if (sessRow.status === 'active') {
            await query(
              "UPDATE tenant_login_sessions SET status = 'expired', revoke_reason = 'expired' WHERE id = $1",
              [sessRow.id]
            ).catch(() => query("UPDATE tenant_login_sessions SET status = 'expired' WHERE id = $1", [sessRow.id]));
            await query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [decoded.sid]);
          }
          return res.status(401).json({
            error: getSessionRevokedMessage('expired', sessRow.revoke_reason || 'expired'),
            code: SESSION_REVOKED_CODE,
          });
        }
      } else {
        // Fallback check for sessions without a tenant_login_sessions record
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
    }

    req.user = {
      sub: decoded.sub,
      email: decoded.email || userRow.email,
      name: decoded.name ?? userRow.name ?? undefined,
      mfa_verified: decoded.mfa_verified,
      sid: decoded.sid,
      iat: typeof decoded.iat === 'number' ? decoded.iat : undefined,
    };
    const projectDefs = getProjectCustomFields(req.apiClient?.custom_fields);
    const customData = parseCustomDataObject(userRow.custom_data);
    const missingRequiredFields = projectDefs.length > 0 ? getMissingRequiredFields(projectDefs, customData) : [];
    req.userProfile = {
      id: userRow.id,
      email: userRow.email,
      name: userRow.name || null,
      email_verified: !!userRow.email_verified,
      mfa_enabled: !!userRow.mfa_enabled,
      created_at: userRow.created_at,
      customData,
      missingRequiredFields,
      profileComplete: missingRequiredFields.length === 0,
    };
    next();
  } catch (error) {
    logger.error({ err: error }, 'Auth middleware verification error');
    return res.status(500).json({ error: 'Internal server error' });
  }
};
