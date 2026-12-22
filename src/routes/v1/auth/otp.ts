import { Router } from 'express';
import { z } from 'zod';
import * as jwt from 'jsonwebtoken';
import { validate } from '../../../middleware/validate';
import { verifyAccessToken } from '../../../services/jwt.service';
import { env } from '../../../config/env';
import { logger } from '../../../utils/logger';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../services/block.service';
import {
  createAndSendProjectOtp,
  verifyProjectOtp,
  resendProjectOtp,
} from '../../../services/otp.service';

const router = Router();

const requestOtpSchema = z.object({
  email: z.string().trim().email(),
  purpose: z.string().trim().min(1).max(60).optional(),
  ttlMinutes: z.coerce.number().int().min(1).max(30).optional(),
});

const verifyOtpSchema = z.object({
  otpToken: z.string().min(10),
  code: z.string().trim().regex(/^\d{6}$/, 'Verification code must be 6 digits'),
});

const resendOtpSchema = z.object({
  otpToken: z.string().min(10),
});

function resolveProjectIdentity(req: any): { clientId: string | null; projectName: string } {
  const isConsole = req.baseUrl.startsWith('/console/auth');
  const clientId = req.apiClient?.id || null;
  const projectName = isConsole ? 'Amygdala' : (String(req.apiClient?.name || 'Amygdala').trim() || 'Amygdala');
  return { clientId, projectName };
}

// POST /v1/auth/otp/request - Requests an emailed 6-digit OTP on behalf of the calling project (x-api-key)
router.post('/request', validate(requestOtpSchema), async (req, res) => {
  try {
    const { clientId, projectName } = resolveProjectIdentity(req);
    const email = req.body.email.trim();
    const purpose = (req.body.purpose || 'verification').trim();
    const ttlMinutes = req.body.ttlMinutes || 10;

    const blockStatus = await getUserOrEmailBlockStatus({ email, clientId });
    if (blockStatus.blocked) {
      return sendBlockedResponse(res, blockStatus.reason);
    }

    const otp = await createAndSendProjectOtp({
      clientId,
      email,
      projectName,
      purpose,
      ttlMinutes,
    });

    if (!otp.delivered) {
      logger.error(
        { clientId, projectName, providerError: otp.error },
        'Project OTP delivery failed across all configured email providers'
      );
      return res.status(503).json({
        error: 'Could not send verification OTP email right now. Configure GMAIL_WEBAPP_URL, BREVO_API_KEY, or a verified Resend domain.',
        code: 'OTP_DELIVERY_FAILED',
        projectName,
      });
    }

    const otpToken = jwt.sign(
      { sub: otp.challengeId, scope: 'project_otp', clientId, email, purpose },
      env.JWT_PRIVATE_KEY,
      { algorithm: 'RS256', expiresIn: `${ttlMinutes}m`, issuer: 'amygdala' }
    );

    // Never return the plaintext OTP code in API responses
    const expiresAt = new Date(Date.now() + otp.expiresInSeconds * 1000).toISOString();
    res.json({
      otpRequired: true,
      otpToken,
      projectName,
      purpose,
      maskedEmail: otp.maskedEmail,
      expiresAt,
      expiresInSeconds: otp.expiresInSeconds,
      message: `A 6-digit verification code for ${projectName} has been sent to ${otp.maskedEmail}.`,
    });
  } catch (err) {
    logger.error({ err }, 'Project OTP request error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/otp/verify - Verifies a project OTP challenge strictly scoped to the calling project
router.post('/verify', validate(verifyOtpSchema), async (req, res) => {
  try {
    const { clientId, projectName } = resolveProjectIdentity(req);
    const { otpToken, code } = req.body;

    let decoded: any;
    try {
      decoded = verifyAccessToken(otpToken);
    } catch {
      return res.status(401).json({ error: 'Verification session expired. Please request a new code.', projectName });
    }
    if (decoded?.scope !== 'project_otp' || !decoded.sub) {
      return res.status(401).json({ error: 'Invalid OTP token.', projectName });
    }
    // Enforce strict tenant isolation so OTP tokens cannot be replayed across projects
    if ((decoded.clientId || null) !== (clientId || null)) {
      return res.status(403).json({ error: 'OTP token does not belong to this project.', projectName });
    }

    const verified = await verifyProjectOtp({
      challengeId: String(decoded.sub),
      clientId,
      code,
    });
    if (!verified.ok || !verified.challenge) {
      return res.status(verified.status || 401).json({
        error: verified.error || 'Invalid verification code.',
        projectName,
      });
    }

    res.json({
      verified: true,
      projectName,
      email: verified.challenge.email,
      purpose: verified.challenge.purpose,
      message: `Verification complete for ${projectName}.`,
    });
  } catch (err) {
    logger.error({ err }, 'Project OTP verify error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/otp/resend - Resends a project OTP code (30s cooldown)
router.post('/resend', validate(resendOtpSchema), async (req, res) => {
  try {
    const { clientId, projectName } = resolveProjectIdentity(req);
    const { otpToken } = req.body;

    let decoded: any;
    try {
      decoded = verifyAccessToken(otpToken);
    } catch {
      return res.status(401).json({ error: 'Verification session expired. Please request a new code.', projectName });
    }
    if (decoded?.scope !== 'project_otp' || !decoded.sub) {
      return res.status(401).json({ error: 'Invalid OTP token.', projectName });
    }
    if ((decoded.clientId || null) !== (clientId || null)) {
      return res.status(403).json({ error: 'OTP token does not belong to this project.', projectName });
    }

    const resent = await resendProjectOtp({
      challengeId: String(decoded.sub),
      clientId,
      projectName,
    });
    if (!resent.ok) {
      return res.status(resent.status || 429).json({
        error: resent.error || 'Could not resend verification code.',
        projectName,
      });
    }

    res.json({
      projectName,
      purpose: resent.purpose,
      maskedEmail: resent.maskedEmail,
      expiresAt: resent.expiresInSeconds ? new Date(Date.now() + resent.expiresInSeconds * 1000).toISOString() : undefined,
      expiresInSeconds: resent.expiresInSeconds,
      message: `A new verification code for ${projectName} has been sent to ${resent.maskedEmail}.`,
    });
  } catch (err) {
    logger.error({ err }, 'Project OTP resend error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
