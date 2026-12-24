import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../middleware/validate';
import { turnstileRequired } from '../../../middleware/turnstile';
import { verifyPassword } from '../../../services/password.service';
import {
  signAccessToken,
  signMfaChallengeToken,
  signOtpChallengeToken,
  verifyOtpChallengeToken,
  resolveAudience,
} from '../../../services/jwt.service';
import { createRefreshToken } from '../../../services/token.service';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { incrementFailedLoginAttempts } from '../../../services/redis.service';
import * as jwt from 'jsonwebtoken';
import { env } from '../../../config/env';
import { setRefreshCookie, setConsoleSessionCookie } from '../../../utils/cookies';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../services/session-policy.service';
import { createAndSendLoginOtp, verifyLoginOtp, resendLoginOtp } from '../../../services/otp.service';

const router = Router();
const bodySchema = z.object({
  email: z.string().email(),
  password: z.string(),
  turnstileToken: z.string().optional(),
});

const verifyOtpSchema = z.object({
  otpToken: z.string().min(10),
  code: z.string().trim().regex(/^\d{6}$/, 'Verification code must be 6 digits'),
});

const resendOtpSchema = z.object({
  otpToken: z.string().min(10),
});

async function isMfaEnabledForClient(req: any, clientId: string | null): Promise<boolean> {
  if (!clientId) return true;
  if (typeof req.apiClient?.require_mfa === 'boolean') return req.apiClient.require_mfa;
  try {
    const r = await query('SELECT COALESCE(require_mfa, true) AS require_mfa FROM api_clients WHERE id = $1', [clientId]);
    return r.rows.length === 0 ? true : !!r.rows[0].require_mfa;
  } catch (err: any) {
    if (err?.code === '42703') return true;
    throw err;
  }
}

async function issueLoginResult(req: any, res: any, user: any, clientId: string | null) {
  if (user.mfa_secret) {
    const projectAllowsMfa = await isMfaEnabledForClient(req, clientId);
    if (projectAllowsMfa) {
      const { mfaToken, expiresAt } = signMfaChallengeToken(user.id, clientId);
      return res.json({ mfaRequired: true, mfaToken, expiresAt });
    }
  }

  const sessionIp = req.ip || req.connection?.remoteAddress || null;
  const deviceInfo = req.header('user-agent');
  const ttlMinutes = await getClientSessionTtlMinutes(clientId);
  const { rawToken: refreshToken, familyId, expiresAt } = await createRefreshToken(user.id, deviceInfo, ttlMinutes);
  const accessToken = signAccessToken(
    { sub: user.id, email: user.email, name: user.name || undefined, mfa_verified: true, sid: familyId, clientId },
    ttlMinutes * 60
  );

  // Record both tenant project sessions and Amygdala platform sessions (client_id IS NULL)
  await createTenantLoginSession({
    clientId,
    userId: user.id,
    userEmail: user.email,
    userName: user.name,
    ipAddress: sessionIp,
    deviceInfo,
    familyId,
    ttlMinutes,
  });

  setRefreshCookie(req, res, refreshToken);
  if (!clientId) {
    setConsoleSessionCookie(req, res, accessToken);
  }
  return res.json({
    accessToken,
    refreshToken,
    expiresAt: expiresAt.toISOString(),
    user: { id: user.id, email: user.email, name: user.name || null },
  });
}

router.post('/', validate(bodySchema), turnstileRequired(), async (req, res) => {
  const email = req.body.email.trim();
  const password = req.body.password;
  const ip = req.ip || req.connection?.remoteAddress || '0.0.0.0';

  try {
    const clientId = req.apiClient?.id || null;
    const isConsoleLogin = req.baseUrl.startsWith('/console/auth');

    const emailBlock = await getUserOrEmailBlockStatus({ email, clientId });
    if (emailBlock.blocked) {
      return sendBlockedResponse(res, emailBlock.reason);
    }

    let result;
    if (clientId) {
      result = await query(
        'SELECT id, email, name, password_hash, mfa_secret FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2',
        [email, clientId]
      );
    } else {
      result = await query(
        'SELECT id, email, name, password_hash, mfa_secret FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL',
        [email]
      );
    }
    const user = result.rows[0];

    if (!user || !user.password_hash) {
      await incrementFailedLoginAttempts(`login_attempts:${email}`);
      await query('INSERT INTO login_attempts (email, ip_address, success, client_id) VALUES ($1, $2, $3, $4)', [email, ip, false, clientId]);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const userBlock = await getUserOrEmailBlockStatus({ userId: user.id, email: user.email, clientId });
    if (userBlock.blocked) {
      return sendBlockedResponse(res, userBlock.reason);
    }

    const isValid = await verifyPassword(user.password_hash, password);
    if (!isValid) {
      await incrementFailedLoginAttempts(`login_attempts:${email}`);
      await query('INSERT INTO login_attempts (email, ip_address, success, client_id) VALUES ($1, $2, $3, $4)', [email, ip, false, clientId]);
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    await query('INSERT INTO login_attempts (email, ip_address, success, client_id) VALUES ($1, $2, $3, $4)', [email, ip, true, clientId]);

    // Normal repeat sign-in uses Turnstile + password (+ optional TOTP MFA).
    // Email OTP is enforced on first-time signup; API projects may still opt into login OTP via require_login_otp.
    const requiresOtp = !isConsoleLogin && !!req.apiClient?.require_login_otp;
    if (requiresOtp) {
      const appName = isConsoleLogin ? 'Amygdala' : (req.apiClient?.name || 'Amygdala');
      const otp = await createAndSendLoginOtp({
        userId: user.id,
        email: user.email,
        clientId,
        appName,
      });

      if (!otp.delivered) {
        return res.status(503).json({
          error: 'Could not deliver your sign-in OTP email. Configure GMAIL_WEBAPP_URL, BREVO_API_KEY, or a verified Resend domain.',
          code: 'OTP_DELIVERY_FAILED',
          projectName: appName,
        });
      }

      const { otpToken, expiresAt: otpExpiresAt } = signOtpChallengeToken(
        { sub: user.id, scope: 'login_otp', challengeId: otp.challengeId, clientId },
        otp.expiresInSeconds
      );

      // Never return the OTP code anywhere in the response
      return res.json({
        otpRequired: true,
        otpToken,
        projectName: appName,
        maskedEmail: otp.maskedEmail,
        expiresAt: otpExpiresAt,
        expiresInSeconds: otp.expiresInSeconds,
        message: `A 6-digit verification code for ${appName} has been sent to ${otp.maskedEmail}.`,
      });
    }

    return await issueLoginResult(req, res, user, clientId);
  } catch (err) {
    logger.error({ err }, 'Login error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /login/verify-otp - Verifies server-side emailed OTP and completes login
router.post('/verify-otp', validate(verifyOtpSchema), async (req, res) => {
  try {
    const { otpToken, code } = req.body;
    let decoded: any;
    try {
      decoded = verifyOtpChallengeToken(otpToken, 'login_otp', { audience: resolveAudience(req.apiClient?.id ?? null) });
    } catch {
      return res.status(401).json({ error: 'Verification session expired or invalid. Please sign in again.' });
    }
    if (!decoded.challengeId || !decoded.sub) {
      return res.status(401).json({ error: 'Invalid verification token.' });
    }

    const userRes = await query(
      'SELECT id, email, name, mfa_secret, client_id FROM users WHERE id = $1',
      [decoded.sub]
    );
    if (userRes.rows.length === 0) {
      return res.status(401).json({ error: 'Account not found.' });
    }
    const user = userRes.rows[0];
    const clientId = req.apiClient?.id ?? decoded.clientId ?? user.client_id ?? null;

    const blockStatus = await getUserOrEmailBlockStatus({ userId: user.id, email: user.email, clientId });
    if (blockStatus.blocked) {
      return sendBlockedResponse(res, blockStatus.reason);
    }

    const verifyRes = await verifyLoginOtp({
      challengeId: String(decoded.challengeId),
      userId: user.id,
      code,
    });
    if (!verifyRes.ok) {
      return res.status(verifyRes.status || 401).json({ error: verifyRes.error || 'Invalid verification code.' });
    }

    return await issueLoginResult(req, res, user, clientId);
  } catch (err) {
    logger.error({ err }, 'Login OTP verify error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /login/resend-otp - Generates and emails a fresh 6-digit OTP (30s cooldown)
router.post('/resend-otp', validate(resendOtpSchema), async (req, res) => {
  try {
    const { otpToken } = req.body;
    let decoded: any;
    try {
      decoded = verifyOtpChallengeToken(otpToken, 'login_otp', { audience: resolveAudience(req.apiClient?.id ?? null) });
    } catch {
      return res.status(401).json({ error: 'Verification session expired or invalid. Please sign in again.' });
    }
    if (!decoded.challengeId || !decoded.sub) {
      return res.status(401).json({ error: 'Invalid verification token.' });
    }

    const userRes = await query('SELECT id, email, client_id FROM users WHERE id = $1', [decoded.sub]);
    if (userRes.rows.length === 0) {
      return res.status(401).json({ error: 'Account not found.' });
    }
    const user = userRes.rows[0];
    const isConsoleLogin = req.baseUrl.startsWith('/console/auth');
    const appName = isConsoleLogin ? 'Amygdala' : (req.apiClient?.name || 'Amygdala');

    const resent = await resendLoginOtp({
      challengeId: String(decoded.challengeId),
      userId: user.id,
      email: user.email,
      appName,
    });
    if (!resent.ok) {
      return res.status(resent.status || 429).json({ error: resent.error || 'Could not resend code.' });
    }

    res.json({
      projectName: appName,
      message: `A new verification code for ${appName} has been sent to ${resent.maskedEmail}.`,
      expiresAt: resent.expiresInSeconds ? new Date(Date.now() + resent.expiresInSeconds * 1000).toISOString() : undefined,
      expiresInSeconds: resent.expiresInSeconds,
      maskedEmail: resent.maskedEmail,
    });
  } catch (err) {
    logger.error({ err }, 'Login OTP resend error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
