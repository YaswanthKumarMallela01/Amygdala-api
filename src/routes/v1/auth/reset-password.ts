import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../middleware/validate';
import { withTransaction } from '../../../db/client';
import { hashToken } from '../../../utils/crypto';
import { hashPassword } from '../../../services/password.service';
import { revokeAllUserTokens } from '../../../services/token.service';
import { logger } from '../../../utils/logger';

const router = Router();
const bodySchema = z.object({
  token: z.string(),
  newPassword: z.string().min(8),
});

router.post('/', validate(bodySchema), async (req, res) => {
  try {
    const { token, newPassword } = req.body;
    const tokenHash = hashToken(token);
    const hashedPassword = await hashPassword(newPassword);

    // Real single-connection PostgreSQL transaction with atomic token consumption
    const userId = await withTransaction(async (client) => {
      const consumed = await client.query(
        `UPDATE password_reset_tokens
         SET used = true
         WHERE token_hash = $1 AND used = false AND expires_at > now()
         RETURNING id, user_id`,
        [tokenHash]
      );
      if (consumed.rows.length === 0) {
        return null;
      }
      const row = consumed.rows[0];
      await client.query(
        'UPDATE users SET password_hash = $1, updated_at = now() WHERE id = $2',
        [hashedPassword, row.user_id]
      );
      // Invalidate any other outstanding reset tokens for this user
      await client.query(
        'UPDATE password_reset_tokens SET used = true WHERE user_id = $1 AND used = false',
        [row.user_id]
      );
      return row.user_id as string;
    });

    if (!userId) {
      return res.status(400).json({ error: 'Invalid or expired reset token' });
    }

    await revokeAllUserTokens(userId);
    return res.json({ message: 'Password reset successfully' });
  } catch (err) {
    logger.error({ err }, 'Reset password error');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
