import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../middleware/validate';
import { query } from '../../../db/client';
import { generateRandomToken, hashToken } from '../../../utils/crypto';
import { sendPasswordResetEmail } from '../../../services/email.service';
import { getUserOrEmailBlockStatus } from '../../../services/block.service';
import { logger } from '../../../utils/logger';

const router = Router();
const bodySchema = z.object({ email: z.string().email() });

router.post('/', validate(bodySchema), async (req, res) => {
  try {
    const email = req.body.email.trim();
    const clientId = req.apiClient?.id || null;
    const appName = req.apiClient?.name || 'Amygdala';

    const { rows } = clientId
      ? await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id = $2', [email, clientId])
      : await query('SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL', [email]);

    if (rows.length > 0) {
      const user = rows[0];
      const blockStatus = await getUserOrEmailBlockStatus({ userId: user.id, email, clientId });
      if (blockStatus.blocked) {
        logger.info({ clientId }, 'Skipped password reset email for blocked user');
      } else {
        const token = generateRandomToken();
        const tokenHash = hashToken(token);

        const expiresAt = new Date();
        expiresAt.setMinutes(expiresAt.getMinutes() + 30);

        await query(
          'INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
          [user.id, tokenHash, expiresAt]
        );

        // Dispatch email asynchronously so clients get an instant response and
        // cannot enumerate accounts via delivery timing differences.
        void sendPasswordResetEmail(email, token, appName)
          .then((result) => {
            if (!result.delivered) {
              logger.warn({ clientId, error: result.error }, 'Password reset email was not delivered');
            }
          })
          .catch((err) => {
            logger.error({ err, clientId }, 'Unhandled password reset email dispatch error');
          });
      }
    }

    res.json({ message: 'If an account with that email exists, a password reset link has been sent.' });
  } catch (err) {
    logger.error({ err }, 'Forgot password error');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
