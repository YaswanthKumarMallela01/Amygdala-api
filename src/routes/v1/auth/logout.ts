import { Router } from 'express';
import { z } from 'zod';
import { validate } from '../../../middleware/validate';
import { revokeRefreshToken } from '../../../services/token.service';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { clearRefreshCookie, clearConsoleSessionCookie } from '../../../utils/cookies';

const router = Router();
const bodySchema = z.object({
  refreshToken: z.string(),
});

router.post('/', validate(bodySchema), async (req, res) => {
  try {
    const { refreshToken } = req.body;
    const familyId = await revokeRefreshToken(refreshToken);
    if (familyId) {
      await query(
        "UPDATE tenant_login_sessions SET status = 'revoked', revoke_reason = 'manual_revoked' WHERE family_id = $1",
        [familyId]
      );
    }
  } catch (err) {
    logger.error({ err }, 'Logout error');
  }
  clearRefreshCookie(req, res);
  clearConsoleSessionCookie(req, res);
  res.status(200).json({ message: 'Logged out successfully' });
});

export default router;
