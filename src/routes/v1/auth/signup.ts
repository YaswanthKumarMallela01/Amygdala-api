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
    const { rawToken: refreshToken, familyId } = await createRefreshToken(user.id, deviceInfo);
    const accessToken = signAccessToken({ sub: user.id, email: user.email, name: user.name || undefined, sid: familyId });

    if (clientId) {
      await query(
        `INSERT INTO tenant_login_sessions (client_id, user_id, user_email, user_name, ip_address, device_info, family_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [clientId, user.id, user.email, user.name, req.ip || null, deviceInfo, familyId]
      );
    }

    setRefreshCookie(req, res, refreshToken);
    res.json({ accessToken, refreshToken, user: { id: user.id, email: user.email, name: user.name || null } });
  } catch (err) {
    logger.error({ err }, 'Signup error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
