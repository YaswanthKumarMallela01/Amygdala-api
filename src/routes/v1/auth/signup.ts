import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../middleware/validate';
import { turnstileRequired } from '../../../middleware/turnstile';
import { hashPassword } from '../../../services/password.service';
import { signAccessToken } from '../../../services/jwt.service';
import { createRefreshToken } from '../../../services/token.service';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { setRefreshCookie } from '../../../utils/cookies';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../services/session-policy.service';

const router = Router();
const bodySchema = z.object({
  email: z.string().email(),
  password: z.string().min(8),
  name: z.string().optional(),
  turnstileToken: z.string(),
});

router.post('/', validate(bodySchema), turnstileRequired(), async (req, res) => {
  const email = req.body.email.trim();
  const password = req.body.password;
  const name = typeof req.body.name === 'string' && req.body.name.trim() ? req.body.name.trim() : null;

  try {
    const clientId = req.apiClient?.id || null;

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

    const hashedPassword = await hashPassword(password);

    const result = await query(
      'INSERT INTO users (email, password_hash, name, client_id) VALUES ($1, $2, $3, $4) RETURNING id, email, name',
      [email, hashedPassword, name, clientId]
    );
    const user = result.rows[0];

    logger.info({ userId: user.id }, 'User signup successful');

    const deviceInfo = req.header('user-agent');
    const ttlMinutes = await getClientSessionTtlMinutes(clientId);
    const { rawToken: refreshToken, familyId, expiresAt } = await createRefreshToken(user.id, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: user.id, email: user.email, name: user.name || undefined, sid: familyId },
      ttlMinutes * 60
    );

    if (clientId) {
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
    }

    setRefreshCookie(req, res, refreshToken);
    res.json({ accessToken, refreshToken, expiresAt: expiresAt.toISOString(), user: { id: user.id, email: user.email, name: user.name || null } });
  } catch (err) {
    logger.error({ err }, 'Signup error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
