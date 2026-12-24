import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../middleware/validate';
import { rotateRefreshToken, revokeTokenFamily, revokeAllUserTokens } from '../../../services/token.service';
import { signAccessToken } from '../../../services/jwt.service';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { setRefreshCookie, clearRefreshCookie } from '../../../utils/cookies';
import {
  getUserOrEmailBlockStatus,
  sendBlockedResponse,
  getSessionRevokedMessage,
  SESSION_REVOKED_CODE,
  SESSION_REVOKED_MESSAGE,
} from '../../../services/block.service';
import { isSessionRevokedInRedis } from '../../../services/redis.service';

const router = Router();
const bodySchema = z.object({
  refreshToken: z.string(),
});

router.post('/', validate(bodySchema), async (req, res) => {
  try {
    const { refreshToken } = req.body;
    const { rawToken: newRawToken, userId, familyId, expiresAt } = await rotateRefreshToken(refreshToken);

    // Reject if the session family was revoked or expired via Amygdala Projects dashboard
    if (await isSessionRevokedInRedis(familyId)) {
      await revokeTokenFamily(familyId);
      clearRefreshCookie(req, res);
      return res.status(401).json({ error: SESSION_REVOKED_MESSAGE, code: SESSION_REVOKED_CODE });
    }
    let sessRow: any = null;
    try {
      const sessCheck = await query(
        'SELECT id, status, expires_at, revoke_reason FROM tenant_login_sessions WHERE family_id = $1 LIMIT 1',
        [familyId]
      );
      sessRow = sessCheck.rows[0] || null;
    } catch (err: any) {
      if (err?.code === '42703') {
        const sessCheck = await query(
          'SELECT id, status FROM tenant_login_sessions WHERE family_id = $1 LIMIT 1',
          [familyId]
        );
        sessRow = sessCheck.rows[0] || null;
      } else {
        throw err;
      }
    }

    if (sessRow && sessRow.status === 'revoked') {
      await revokeTokenFamily(familyId);
      clearRefreshCookie(req, res);
      return res.status(401).json({
        error: getSessionRevokedMessage(sessRow.status, sessRow.revoke_reason),
        code: SESSION_REVOKED_CODE,
      });
    }
    const effectiveExpiresAt = sessRow?.expires_at ? new Date(sessRow.expires_at) : expiresAt;
    if ((sessRow && sessRow.status === 'expired') || effectiveExpiresAt.getTime() <= Date.now()) {
      if (sessRow && sessRow.status === 'active') {
        await query("UPDATE tenant_login_sessions SET status = 'expired', revoke_reason = 'expired' WHERE id = $1", [sessRow.id])
          .catch(() => query("UPDATE tenant_login_sessions SET status = 'expired' WHERE id = $1", [sessRow.id]));
      }
      await revokeTokenFamily(familyId);
      clearRefreshCookie(req, res);
      return res.status(401).json({
        error: getSessionRevokedMessage('expired', sessRow?.revoke_reason || 'expired'),
        code: SESSION_REVOKED_CODE,
      });
    }

    const result = await query('SELECT email, name, client_id FROM users WHERE id = $1', [userId]);
    if (result.rows.length === 0) {
      await revokeTokenFamily(familyId);
      clearRefreshCookie(req, res);
      return res.status(401).json({ error: 'Invalid refresh token' });
    }
    const { email, name, client_id: userClientId } = result.rows[0];

    const blockStatus = await getUserOrEmailBlockStatus({
      userId,
      email,
      clientId: req.apiClient?.id ?? userClientId ?? null,
    });
    if (blockStatus.blocked) {
      await revokeAllUserTokens(userId);
      clearRefreshCookie(req, res);
      return sendBlockedResponse(res, blockStatus.reason);
    }

    await query(
      "UPDATE tenant_login_sessions SET last_active_at = now() WHERE family_id = $1 AND status = 'active'",
      [familyId]
    );

    const remainingSeconds = Math.floor((effectiveExpiresAt.getTime() - Date.now()) / 1000);
    const accessToken = signAccessToken(
      { sub: userId, email, name: name || undefined, sid: familyId, clientId: userClientId ?? null },
      remainingSeconds
    );

    setRefreshCookie(req, res, newRawToken);
    res.json({
      accessToken,
      refreshToken: newRawToken,
      expiresAt: effectiveExpiresAt.toISOString(),
      user: { id: userId, email, name: name || null },
    });
  } catch (err: any) {
    if (err.message === 'Token reuse detected') {
      logger.warn('Token reuse detected');
      return res.status(401).json({ error: 'Token reuse detected, please login again', code: SESSION_REVOKED_CODE });
    }
    if (err.message === 'Refresh token expired') {
      return res.status(401).json({ error: 'Your session has expired. Please sign in again.', code: SESSION_REVOKED_CODE });
    }
    logger.error({ err }, 'Refresh token error');
    res.status(401).json({ error: 'Invalid refresh token', code: SESSION_REVOKED_CODE });
  }
});

export default router;
