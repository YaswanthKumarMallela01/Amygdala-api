import { Router } from 'express';
import { z } from 'zod';
import * as jwt from 'jsonwebtoken';
import { validate } from '../../../middleware/validate';
import { turnstileRequired } from '../../../middleware/turnstile';
import { hashPassword } from '../../../services/password.service';
import {
  signAccessToken,
  signOtpChallengeToken,
  verifyOtpChallengeToken,
  resolveAudience,
} from '../../../services/jwt.service';
import { createRefreshToken } from '../../../services/token.service';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { env } from '../../../config/env';
import { setRefreshCookie } from '../../../utils/cookies';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../services/session-policy.service';
import { createAndSendPendingSignupOtp, verifyPendingSignupOtp, resendPendingSignupOtp } from '../../../services/otp.service';
import {
  ensureCustomFieldsSchema,
  getProjectCustomFields,
  validateAndMergeCustomData,
} from '../../../services/custom-fields.service';

const router = Router();
const bodySchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  name: z.string().optional(),
  turnstileToken: z.string(),
  customData: z.record(z.string(), z.any()).optional(),
  custom_data: z.record(z.string(), z.any()).optional(),
  customFields: z.record(z.string(), z.any()).optional(),
});

const verifyOtpSchema = z.object({
  signupOtpToken: z.string().min(10),
  code: z.string().trim().regex(/^\d{6}$/, 'Verification code must be 6 digits'),
});

const resendOtpSchema = z.object({
  signupOtpToken: z.string().min(10),
});

router.post('/', validate(bodySchema), turnstileRequired(), async (req, res) => {
  const email = req.body.email.trim();
  const password = req.body.password;
  const name = typeof req.body.name === 'string' && req.body.name.trim() ? req.body.name.trim() : null;

  try {
    const clientId = req.apiClient?.id || null;
    const isConsoleSignup = req.baseUrl.startsWith('/console/auth');

    const blockStatus = await getUserOrEmailBlockStatus({ email, clientId });
    if (blockStatus.blocked) {
      return sendBlockedResponse(res, blockStatus.reason);
    }

    let existing;
    if (clientId) {
      existing = await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2', [email, clientId]);
    } else {
      existing = await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL', [email]);
    }

    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Email already exists' });
    }

    // Validate optional/required per-project custom columns (100% no-op for projects with no custom fields like Dogear)
    const projectDefs = isConsoleSignup ? [] : getProjectCustomFields(req.apiClient?.custom_fields);
    const submittedCustom = req.body.customData ?? req.body.custom_data ?? req.body.customFields;
    const customCheck = validateAndMergeCustomData({
      defs: projectDefs,
      submitted: submittedCustom,
      requireAll: projectDefs.length > 0,
    });
    if (!customCheck.ok) {
      return res.status(400).json({
        error: customCheck.error,
        code: customCheck.code,
        field: customCheck.field,
        missingFields: customCheck.missingFields,
      });
    }

    const hashedPassword = await hashPassword(password);

    // Require Email OTP verification on first-time signup on Amygdala Console always,
    // and on API projects when require_signup_otp is enabled.
    const requiresSignupOtp = isConsoleSignup || !!(req.apiClient as any)?.require_signup_otp;
    if (requiresSignupOtp) {
      const appName = isConsoleSignup ? 'Amygdala' : (req.apiClient?.name || 'Amygdala');
      const otp = await createAndSendPendingSignupOtp({
        email,
        name,
        passwordHash: hashedPassword,
        clientId,
        customData: customCheck.data,
        appName,
      });

      if (!otp.delivered) {
        logger.error(
          { clientId, isConsoleSignup, providerError: otp.error },
          'Signup OTP delivery failed across all configured email providers'
        );
        return res.status(503).json({
          error: isConsoleSignup
            ? 'Could not send verification OTP email from amygdala.auth@gmail.com. Render Free blocks outbound SMTP ports 465/587 — configure GMAIL_WEBAPP_URL (Gmail HTTPS relay), BREVO_API_KEY, or a verified Resend domain.'
            : 'Could not send verification OTP email right now. Please try again shortly.',
          code: 'OTP_DELIVERY_FAILED',
        });
      }

      const { otpToken: signupOtpToken, expiresAt: otpExpiresAt } = signOtpChallengeToken(
        { sub: otp.pendingId, scope: 'signup_otp', clientId },
        otp.expiresInSeconds
      );

      // Never return the OTP code anywhere in the response
      return res.json({
        otpRequired: true,
        signupOtpToken,
        projectName: appName,
        maskedEmail: otp.maskedEmail,
        expiresAt: otpExpiresAt,
        expiresInSeconds: otp.expiresInSeconds,
        message: `A 6-digit verification code for ${appName} has been sent to ${otp.maskedEmail}.`,
      });
    }

    let result;
    if (projectDefs.length > 0) {
      await ensureCustomFieldsSchema();
      result = await query(
        'INSERT INTO users (email, password_hash, name, client_id, custom_data) VALUES ($1, $2, $3, $4, $5::jsonb) RETURNING id, email, name, custom_data',
        [email, hashedPassword, name, clientId, JSON.stringify(customCheck.data)]
      );
    } else {
      result = await query(
        'INSERT INTO users (email, password_hash, name, client_id) VALUES ($1, $2, $3, $4) RETURNING id, email, name',
        [email, hashedPassword, name, clientId]
      );
    }
    const user = result.rows[0];

    logger.info({ userId: user.id }, 'User signup successful');

    const deviceInfo = req.header('user-agent');
    const ttlMinutes = await getClientSessionTtlMinutes(clientId);
    const { rawToken: refreshToken, familyId, expiresAt } = await createRefreshToken(user.id, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: user.id, email: user.email, name: user.name || undefined, sid: familyId, clientId },
      ttlMinutes * 60
    );

    await createTenantLoginSession({
      clientId,
      userId: user.id,
      userEmail: user.email,
      userName: user.name,
      ipAddress: req.ip || null,
      deviceInfo,
      familyId,
      ttlMinutes,
    });

    setRefreshCookie(req, res, refreshToken);
    res.json({
      accessToken,
      refreshToken,
      expiresAt: expiresAt.toISOString(),
      user: {
        id: user.id,
        email: user.email,
        name: user.name || null,
        ...(projectDefs.length > 0 ? { customData: customCheck.data, missingRequiredFields: [], profileComplete: true } : {}),
      },
    });
  } catch (err) {
    logger.error({ err }, 'Signup error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /signup/verify-otp - Completes first-time signup after verifying emailed 6-digit OTP
router.post('/verify-otp', validate(verifyOtpSchema), async (req, res) => {
  try {
    const { signupOtpToken, code } = req.body;
    let decoded: any;
    try {
      decoded = verifyOtpChallengeToken(signupOtpToken, 'signup_otp', { audience: resolveAudience(req.apiClient?.id ?? null) });
    } catch {
      return res.status(401).json({ error: 'Verification session expired or invalid. Please sign up again.' });
    }
    if (!decoded.sub) {
      return res.status(401).json({ error: 'Invalid signup verification token.' });
    }

    const verified = await verifyPendingSignupOtp({ pendingId: String(decoded.sub), code });
    if (!verified.ok || !verified.signup) {
      return res.status(verified.status || 401).json({ error: verified.error || 'Invalid verification code.' });
    }

    const { email, name, passwordHash, clientId, customData } = verified.signup;

    const blockStatus = await getUserOrEmailBlockStatus({ email, clientId });
    if (blockStatus.blocked) {
      return sendBlockedResponse(res, blockStatus.reason);
    }

    const existing = clientId
      ? await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2', [email, clientId])
      : await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL', [email]);
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Email already exists' });
    }

    await ensureCustomFieldsSchema();
    const result = await query(
      'INSERT INTO users (email, password_hash, name, email_verified, client_id, custom_data) VALUES ($1, $2, $3, true, $4, $5::jsonb) RETURNING id, email, name, custom_data',
      [email, passwordHash, name, clientId, JSON.stringify(customData || {})]
    );
    const user = result.rows[0];
    logger.info({ userId: user.id, clientId }, 'First-time user verified via email OTP and created');

    const deviceInfo = req.header('user-agent');
    const ttlMinutes = await getClientSessionTtlMinutes(clientId);
    const { rawToken: refreshToken, familyId, expiresAt } = await createRefreshToken(user.id, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: user.id, email: user.email, name: user.name || undefined, mfa_verified: true, sid: familyId, clientId },
      ttlMinutes * 60
    );

    await createTenantLoginSession({
      clientId,
      userId: user.id,
      userEmail: user.email,
      userName: user.name,
      ipAddress: req.ip || null,
      deviceInfo,
      familyId,
      ttlMinutes,
    });

    setRefreshCookie(req, res, refreshToken);
    const hasCustom = customData && Object.keys(customData).length > 0;
    res.json({
      accessToken,
      refreshToken,
      expiresAt: expiresAt.toISOString(),
      user: {
        id: user.id,
        email: user.email,
        name: user.name || null,
        ...(hasCustom ? { customData, missingRequiredFields: [], profileComplete: true } : {}),
      },
    });
  } catch (err) {
    logger.error({ err }, 'Signup OTP verify error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /signup/resend-otp - Resends first-time signup OTP (30s cooldown)
router.post('/resend-otp', validate(resendOtpSchema), async (req, res) => {
  try {
    const { signupOtpToken } = req.body;
    let decoded: any;
    try {
      decoded = verifyOtpChallengeToken(signupOtpToken, 'signup_otp', { audience: resolveAudience(req.apiClient?.id ?? null) });
    } catch {
      return res.status(401).json({ error: 'Verification session expired or invalid. Please sign up again.' });
    }
    if (!decoded.sub) {
      return res.status(401).json({ error: 'Invalid signup verification token.' });
    }

    const isConsoleSignup = req.baseUrl.startsWith('/console/auth');
    const appName = isConsoleSignup ? 'Amygdala' : (req.apiClient?.name || 'Amygdala');
    const resent = await resendPendingSignupOtp({ pendingId: String(decoded.sub), appName });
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
    logger.error({ err }, 'Signup OTP resend error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
