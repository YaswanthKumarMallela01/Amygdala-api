import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../../middleware/validate';
import { authenticator } from 'otplib';
import { verifyMfaOrAccessToken, signAccessToken, resolveAudience } from '../../../../services/jwt.service';
import { createRefreshToken } from '../../../../services/token.service';
import { getMfaAttempts, incrementMfaAttempts, clearMfaAttempts } from '../../../../services/redis.service';
import { query, withTransaction } from '../../../../db/client';
import { logger } from '../../../../utils/logger';
import { setRefreshCookie } from '../../../../utils/cookies';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../../services/session-policy.service';
import {
  encryptMfaSecret,
  decryptMfaSecret,
  isEncryptedMfaSecret,
  generateRecoveryCodes,
  hashRecoveryCode,
} from '../../../../services/mfa-crypto.service';
import { recordAuditEvent } from '../../../../services/audit.service';

const router = Router();
const MAX_MFA_ATTEMPTS_PER_ACCOUNT = 5;

const bodySchema = z.object({
  code: z.string().trim().regex(/^\d{6}$/, 'Verification code must be 6 digits').optional(),
  recoveryCode: z.string().trim().min(6, 'Invalid recovery code').optional(),
  mfaToken: z.string().min(10).optional(),
}).refine((data) => Boolean(data.code || data.recoveryCode), {
  message: 'Provide either a 6-digit authenticator code or a recoveryCode.',
});

function verifyTotpWithStep(code: string, secret: string): { valid: boolean; step: number | null } {
  const delta = authenticator.checkDelta(code, secret);
  if (delta === null) {
    return { valid: false, step: null };
  }
  const stepSeconds = authenticator.allOptions().step || 30;
  const currentStep = Math.floor(Date.now() / 1000 / stepSeconds);
  return { valid: true, step: currentStep + delta };
}

router.post('/', validate(bodySchema), async (req, res) => {
  try {
    const { code, recoveryCode, mfaToken: bodyToken } = req.body;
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

    // Per-account MFA attempt limit (protects against distributed IP brute force)
    const attempts = await getMfaAttempts(userId);
    if (attempts >= MAX_MFA_ATTEMPTS_PER_ACCOUNT) {
      await recordAuditEvent({
        req,
        eventType: 'mfa.verify_locked',
        actorUserId: userId,
        targetUserId: userId,
        clientId: req.apiClient?.id ?? decoded.clientId ?? null,
        outcome: 'blocked',
      });
      return res.status(429).json({
        error: 'Too many failed MFA attempts for this account. Please wait 15 minutes and try again.',
        code: 'MFA_LOCKED',
      });
    }

    const { rows } = await query(
      'SELECT mfa_secret, mfa_pending_secret, mfa_last_verified_step, email, name, client_id FROM users WHERE id = $1',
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
      if (!code) {
        return res.status(400).json({
          error: 'A 6-digit authenticator code is required to confirm MFA enrollment.',
          code: 'INVALID_MFA_CODE',
        });
      }

      const candidateStored = user.mfa_pending_secret || user.mfa_secret;
      if (!candidateStored) {
        return res.status(400).json({
          error: 'MFA is not enabled or pending for this account.',
          code: 'MFA_NOT_ENABLED',
        });
      }

      const secret = decryptMfaSecret(candidateStored);
      const result = verifyTotpWithStep(code, secret);
      if (!result.valid || result.step === null) {
        await incrementMfaAttempts(userId);
        return res.status(400).json({
          error: 'Invalid 6-digit authenticator code. Please try again.',
          code: 'INVALID_MFA_CODE',
        });
      }

      await clearMfaAttempts(userId);

      // Confirming a pending enrollment promotes it to active MFA and issues fresh hashed single-use recovery codes
      if (user.mfa_pending_secret) {
        const encryptedActive = encryptMfaSecret(secret);
        const batch = generateRecoveryCodes(10);
        await withTransaction(async (client) => {
          await client.query(
            `UPDATE users
             SET mfa_secret = $1,
                 mfa_pending_secret = NULL,
                 mfa_enabled_at = now(),
                 mfa_last_verified_step = $2,
                 updated_at = now()
             WHERE id = $3`,
            [encryptedActive, result.step, userId]
          );
          await client.query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [userId]);
          for (const hash of batch.hashes) {
            await client.query(
              'INSERT INTO mfa_recovery_codes (user_id, code_hash) VALUES ($1, $2)',
              [userId, hash]
            );
          }
        });
        await recordAuditEvent({
          req,
          eventType: 'mfa.enabled',
          actorUserId: userId,
          targetUserId: userId,
          clientId: effectiveClientId,
          outcome: 'success',
        });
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

    let usedRecoveryCode = false;
    let verifiedStep: number | null = null;

    if (recoveryCode) {
      const codeHash = hashRecoveryCode(recoveryCode);
      const consumedRecovery = await query(
        `UPDATE mfa_recovery_codes
         SET used_at = now()
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
         RETURNING id`,
        [userId, codeHash]
      );
      if (consumedRecovery.rows.length === 0) {
        const nextCount = await incrementMfaAttempts(userId);
        if (nextCount >= MAX_MFA_ATTEMPTS_PER_ACCOUNT) {
          return res.status(429).json({
            error: 'Too many failed MFA attempts for this account. Please wait 15 minutes and try again.',
            code: 'MFA_LOCKED',
          });
        }
        return res.status(400).json({
          error: 'Invalid or already used recovery code.',
          code: 'INVALID_MFA_CODE',
        });
      }
      usedRecoveryCode = true;
    } else if (code) {
      const secret = decryptMfaSecret(user.mfa_secret);
      const result = verifyTotpWithStep(code, secret);
      if (!result.valid || result.step === null) {
        const nextCount = await incrementMfaAttempts(userId);
        if (nextCount >= MAX_MFA_ATTEMPTS_PER_ACCOUNT) {
          return res.status(429).json({
            error: 'Too many failed MFA attempts for this account. Please wait 15 minutes and try again.',
            code: 'MFA_LOCKED',
          });
        }
        return res.status(400).json({
          error: 'Invalid 6-digit authenticator code. Please try again.',
          code: 'INVALID_MFA_CODE',
        });
      }
      verifiedStep = result.step;
    }

    // Atomically block TOTP code replay within the same or earlier 30s time step
    if (!usedRecoveryCode && verifiedStep !== null) {
      const replayGuard = await query(
        `UPDATE users
         SET mfa_last_verified_step = $1,
             mfa_secret = $2,
             updated_at = now()
         WHERE id = $3
           AND COALESCE(mfa_last_verified_step, -1) < $1
         RETURNING id`,
        [
          verifiedStep,
          isEncryptedMfaSecret(user.mfa_secret)
            ? user.mfa_secret
            : encryptMfaSecret(decryptMfaSecret(user.mfa_secret)),
          userId,
        ]
      );
      if (replayGuard.rows.length === 0) {
        return res.status(400).json({
          error: 'This authenticator code was already used. Please wait for the next 6-digit code.',
          code: 'INVALID_MFA_CODE',
        });
      }
    }

    // Enforce single-use MFA challenge token (consumed_challenge_jtis)
    if (decoded.jti) {
      const consumedJti = await query(
        `INSERT INTO consumed_challenge_jtis (jti, purpose, user_id, expires_at)
         VALUES ($1, 'mfa_login', $2, to_timestamp($3))
         ON CONFLICT (jti) DO NOTHING
         RETURNING jti`,
        [decoded.jti, userId, decoded.exp]
      );
      if (consumedJti.rows.length === 0) {
        return res.status(401).json({
          error: 'This MFA verification challenge has already been used. Please sign in again.',
          code: 'MFA_TOKEN_ALREADY_USED',
        });
      }
    }

    await clearMfaAttempts(userId);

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
    await recordAuditEvent({
      req,
      eventType: usedRecoveryCode ? 'mfa.recovery_code_used' : 'mfa.verify_succeeded',
      actorUserId: userId,
      targetUserId: userId,
      clientId: effectiveClientId,
      outcome: 'success',
    });
    return res.json({
      accessToken,
      refreshToken: rawToken,
      expiresAt: expiresAt.toISOString(),
      user: { id: userId, email: user.email, name: user.name || null },
      ...(usedRecoveryCode ? { recoveryCodeUsed: true } : {}),
    });
  } catch (err) {
    logger.error({ err }, 'MFA verify error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
