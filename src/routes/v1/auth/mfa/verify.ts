import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../../middleware/validate';
import { authenticator } from 'otplib';
import { verifyMfaOrAccessToken, signAccessToken, resolveAudience } from '../../../../services/jwt.service';
import { createRefreshToken } from '../../../../services/token.service';
import { query } from '../../../../db/client';
import { logger } from '../../../../utils/logger';
import { setRefreshCookie } from '../../../../utils/cookies';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../../services/session-policy.service';
import {
  encryptMfaSecret,
  decryptMfaSecret,
  generateRecoveryCodes,
} from '../../../../services/mfa-crypto.service';

const router = Router();
const bodySchema = z.object({
  code: z.string().trim().regex(/^\d{6}$/, 'Verification code must be 6 digits'),
  mfaToken: z.string().min(10).optional(),
});

router.post('/', validate(bodySchema), async (req, res) => {
  try {
    const { code, mfaToken: bodyToken } = req.body;
    const authHeader = req.headers.authorization;
    const headerToken = authHeader && authHeader.startsWith('Bearer ')
      ? authHeader.substring(7).trim()
      : '';
    const token = headerToken || (typeof bodyToken === 'string' ? bodyToken.trim() : '');

    if (!token) {
      return res.status(401).json({
        error: 'Missing MFA verification token. Please sign in again.',
        code: 'MFA_TOKEN_INVALID',
      });
    }

    const verified = verifyMfaOrAccessToken(token, { audience: resolveAudience(req.apiClient?.id ?? null) });
    if (!verified.ok) {
      return res.status(401).json({
        error: verified.error,
        code: verified.code,
      });
    }

    const decoded = verified.decoded;
    const isMfaLogin = decoded.scope === 'mfa' || decoded.purpose === 'mfa_pending';
    const isEnrollment = !isMfaLogin;

    // Reject unrelated scoped challenge tokens (e.g., login_otp, signup_otp, project_otp)
    if (decoded.scope && decoded.scope !== 'mfa') {
      return res.status(401).json({
        error: 'Invalid MFA verification token. Please sign in again.',
        code: 'MFA_TOKEN_INVALID',
      });
    }

    // Enforce project isolation when a login MFA token is scoped to an API client
    if (isMfaLogin && req.apiClient?.id && decoded.clientId && decoded.clientId !== req.apiClient.id) {
      return res.status(403).json({
        error: 'MFA verification token does not belong to this project.',
        code: 'MFA_TOKEN_INVALID',
      });
    }

    const userId = decoded.sub;
    const { rows } = await query(
      'SELECT mfa_secret, mfa_pending_secret, email, name, client_id FROM users WHERE id = $1',
      [userId]
    );
    if (rows.length === 0) {
      return res.status(400).json({
        error: 'MFA is not enabled or pending for this account.',
        code: 'MFA_NOT_ENABLED',
      });
    }

    const user = rows[0];
    const effectiveClientId = req.apiClient?.id ?? decoded.clientId ?? user.client_id ?? null;

    const blockStatus = await getUserOrEmailBlockStatus({
      userId,
      email: user.email,
      clientId: effectiveClientId,
    });
    if (blockStatus.blocked) {
      return sendBlockedResponse(res, blockStatus.reason);
    }

    if (isEnrollment) {
      const candidateStored = user.mfa_pending_secret || user.mfa_secret;
      if (!candidateStored) {
        return res.status(400).json({
          error: 'MFA is not enabled or pending for this account.',
          code: 'MFA_NOT_ENABLED',
        });
      }

      const secret = decryptMfaSecret(candidateStored);
      const isValid = authenticator.verify({ token: code, secret });
      if (!isValid) {
        return res.status(400).json({
          error: 'Invalid 6-digit authenticator code. Please try again.',
          code: 'INVALID_MFA_CODE',
        });
      }

      // Confirming a pending enrollment promotes it to active MFA and issues fresh hashed single-use recovery codes
      if (user.mfa_pending_secret) {
        const encryptedActive = encryptMfaSecret(secret);
        const batch = generateRecoveryCodes(10);
        await query(
          `UPDATE users
           SET mfa_secret = $1,
               mfa_pending_secret = NULL,
               mfa_enabled_at = now(),
               mfa_last_verified_step = NULL,
               updated_at = now()
           WHERE id = $2`,
          [encryptedActive, userId]
        );
        await query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [userId]);
        for (const hash of batch.hashes) {
          await query(
            'INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)',
            [userId, hash]
          );
        }
        return res.json({
          message: 'MFA enabled successfully',
          mfaEnabled: true,
          recoveryCodes: batch.plaintext,
        });
      }

      return res.json({ message: 'MFA enabled successfully', mfaEnabled: true });
    }

    if (!user.mfa_secret) {
      return res.status(400).json({
        error: 'MFA is not enabled or pending for this account.',
        code: 'MFA_NOT_ENABLED',
      });
    }

    const secret = decryptMfaSecret(user.mfa_secret);
    const isValid = authenticator.verify({ token: code, secret });
    if (!isValid) {
      return res.status(400).json({
        error: 'Invalid 6-digit authenticator code. Please try again.',
        code: 'INVALID_MFA_CODE',
      });
    }

    const deviceInfo = req.header('user-agent');
    const ttlMinutes = await getClientSessionTtlMinutes(effectiveClientId);
    const { rawToken, familyId, expiresAt } = await createRefreshToken(userId, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: userId, email: user.email, name: user.name || undefined, mfa_verified: true, sid: familyId, clientId: effectiveClientId },
      ttlMinutes * 60
    );
    await createTenantLoginSession({
      clientId: effectiveClientId,
      userId,
      userEmail: user.email,
      userName: user.name || null,
      ipAddress: req.ip || null,
      deviceInfo: deviceInfo || null,
      familyId,
      ttlMinutes,
    });

    setRefreshCookie(req, res, rawToken);
    return res.json({
      accessToken,
      refreshToken: rawToken,
      expiresAt: expiresAt.toISOString(),
      user: { id: userId, email: user.email, name: user.name || null },
    });
  } catch (err) {
    logger.error({ err }, 'MFA verify error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
