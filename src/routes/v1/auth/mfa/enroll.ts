import { Router } from 'express';
import { z } from 'zod';
import { authenticator } from 'otplib';
import QRCode from 'qrcode';
import { authMiddleware } from '../../../../middleware/auth';
import { query, withTransaction } from '../../../../db/client';
import { verifyPassword } from '../../../../services/password.service';
import {
  encryptMfaSecret,
  decryptMfaSecret,
  hashRecoveryCode,
} from '../../../../services/mfa-crypto.service';
import { recordAuditEvent } from '../../../../services/audit.service';
import { logger } from '../../../../utils/logger';

const router = Router();
const REAUTH_MAX_AGE_SECONDS = 10 * 60; // 10 minutes

const reauthBodySchema = z.object({
  password: z.string().min(1).optional(),
  currentCode: z.string().trim().regex(/^\d{6}$/).optional(),
  code: z.string().trim().regex(/^\d{6}$/).optional(),
  recoveryCode: z.string().trim().min(6).optional(),
});

async function hasRecentReauth(params: {
  user: {
    id: string;
    password_hash: string | null;
    mfa_secret: string | null;
  };
  tokenIat?: number;
  password?: string;
  code?: string;
  recoveryCode?: string;
  consumeRecoveryCode?: boolean;
}): Promise<boolean> {
  const { user, tokenIat, password, code, recoveryCode, consumeRecoveryCode } = params;

  // 1) Password verification (Argon2id)
  if (password && user.password_hash) {
    const ok = await verifyPassword(user.password_hash, password);
    if (ok) return true;
  }

  // 2) Current TOTP verification
  if (code && user.mfa_secret) {
    try {
      const secret = decryptMfaSecret(user.mfa_secret);
      if (authenticator.verify({ token: code, secret })) return true;
    } catch {
      // fall through
    }
  }

  // 3) Single-use recovery code verification
  if (recoveryCode) {
    const codeHash = hashRecoveryCode(recoveryCode);
    if (consumeRecoveryCode) {
      const consumed = await query(
        `UPDATE mfa_recovery_codes
         SET used_at = now()
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
         RETURNING id`,
        [user.id, codeHash]
      );
      if (consumed.rows.length > 0) return true;
    } else {
      const found = await query(
        `SELECT id FROM mfa_recovery_codes
         WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL
         LIMIT 1`,
        [user.id, codeHash]
      );
      if (found.rows.length > 0) return true;
    }
  }

  // 4) Recently issued access token (within 10 minutes)
  if (typeof tokenIat === 'number') {
    const ageSeconds = Math.floor(Date.now() / 1000) - tokenIat;
    if (ageSeconds >= 0 && ageSeconds <= REAUTH_MAX_AGE_SECONDS) {
      return true;
    }
  }

  return false;
}

router.post('/', authMiddleware, async (req, res) => {
  try {
    if (!req.user || !req.user.sub) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const parsed = reauthBodySchema.safeParse(req.body || {});
    const body = parsed.success ? parsed.data : {};

    const userRes = await query(
      'SELECT id, email, password_hash, mfa_secret FROM users WHERE id = $1',
      [req.user.sub]
    );
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    const userRow = userRes.rows[0];

    // Replacing an already-enabled MFA secret requires recent re-authentication
    if (userRow.mfa_secret) {
      const reauthed = await hasRecentReauth({
        user: userRow,
        tokenIat: req.user.iat,
        password: body.password,
        code: body.currentCode || body.code,
        recoveryCode: body.recoveryCode,
        consumeRecoveryCode: false,
      });
      if (!reauthed) {
        await recordAuditEvent({
          req,
          eventType: 'mfa.replace_denied',
          actorUserId: req.user.sub,
          targetUserId: req.user.sub,
          clientId: req.apiClient?.id ?? null,
          outcome: 'blocked',
          metadata: { reason: 'reauth_required' },
        });
        return res.status(403).json({
          error: 'Recent re-authentication is required to replace MFA. Please confirm your password, current authenticator code, or sign in again.',
          code: 'REAUTH_REQUIRED',
        });
      }
    }

    const secret = authenticator.generateSecret();
    const encryptedPending = encryptMfaSecret(secret);

    // Keep new secret pending until confirmed by a valid TOTP code on POST /mfa/verify
    await query(
      'UPDATE users SET mfa_pending_secret = $1, updated_at = now() WHERE id = $2',
      [encryptedPending, req.user.sub]
    );
    await recordAuditEvent({
      req,
      eventType: 'mfa.enroll_started',
      actorUserId: req.user.sub,
      targetUserId: req.user.sub,
      clientId: req.apiClient?.id ?? null,
      outcome: 'success',
    });

    const uri = authenticator.keyuri(req.user.email, 'Amygdala', secret);
    const qrCode = await QRCode.toDataURL(uri);

    return res.json({ secret, qrCode, uri, pending: true });
  } catch (err) {
    logger.error({ err }, 'MFA enroll error');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

router.delete('/', authMiddleware, async (req, res) => {
  try {
    if (!req.user || !req.user.sub) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const parsed = reauthBodySchema.safeParse(req.body || {});
    const body = parsed.success ? parsed.data : {};

    const userRes = await query(
      'SELECT id, email, password_hash, mfa_secret FROM users WHERE id = $1',
      [req.user.sub]
    );
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    const userRow = userRes.rows[0];

    const reauthed = await hasRecentReauth({
      user: userRow,
      tokenIat: req.user.iat,
      password: body.password,
      code: body.currentCode || body.code,
      recoveryCode: body.recoveryCode,
      consumeRecoveryCode: true,
    });
    if (!reauthed) {
      return res.status(403).json({
        error: 'Recent re-authentication is required to disable MFA. Please confirm your password, current authenticator code, recovery code, or sign in again.',
        code: 'REAUTH_REQUIRED',
      });
    }

    await withTransaction(async (client) => {
      await client.query(
        `UPDATE users
         SET mfa_secret = NULL,
             mfa_pending_secret = NULL,
             mfa_last_verified_step = NULL,
             mfa_enabled_at = NULL,
             updated_at = now()
         WHERE id = $1`,
        [req.user!.sub]
      );
      await client.query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [req.user!.sub]);
    });
    await recordAuditEvent({
      req,
      eventType: 'mfa.disabled',
      actorUserId: req.user.sub,
      targetUserId: req.user.sub,
      clientId: req.apiClient?.id ?? null,
      outcome: 'success',
    });

    return res.json({ message: 'MFA disabled successfully', mfaEnabled: false });
  } catch (err) {
    logger.error({ err }, 'MFA disable error');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
