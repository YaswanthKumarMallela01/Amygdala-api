import { Router } from 'express';
import { z } from 'zod';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { query } from '../../../db/client';
import { revokeAllUserTokens } from '../../../services/token.service';
import { clearRefreshCookie } from '../../../utils/cookies';
import { logger } from '../../../utils/logger';

const router = Router();

const updateProfileSchema = z.object({
  name: z.string().min(1).max(100).optional(),
});

async function ensurePastUsersTable(): Promise<void> {
  await query(`
    CREATE TABLE IF NOT EXISTS past_users (
      id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
      original_user_id UUID NOT NULL,
      client_id UUID REFERENCES api_clients(id) ON DELETE SET NULL,
      email TEXT NOT NULL,
      name TEXT,
      email_verified BOOLEAN NOT NULL DEFAULT false,
      had_mfa BOOLEAN NOT NULL DEFAULT false,
      oauth_providers TEXT[] NOT NULL DEFAULT '{}',
      original_created_at TIMESTAMPTZ,
      deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
      deletion_reason TEXT NOT NULL DEFAULT 'user_requested',
      deleted_from_origin TEXT
    )
  `);
}

// GET /v1/auth/me (lightweight: reuses profile row already fetched in authMiddleware)
router.get('/', authMiddleware, async (req, res) => {
  try {
    if (req.userProfile) {
      return res.json(req.userProfile);
    }
    const userId = req.user?.sub;
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    const result = await query(
      'SELECT id, email, name, email_verified, (mfa_secret IS NOT NULL) AS mfa_enabled, created_at FROM users WHERE id = $1',
      [userId]
    );
    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }
    res.json(result.rows[0]);
  } catch (err) {
    logger.error({ err }, 'Error fetching current user');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// PATCH /v1/auth/me - Update profile name
router.patch('/', authMiddleware, validate(updateProfileSchema), async (req, res) => {
  try {
    const userId = req.user?.sub;
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const { name } = req.body;
    await query(
      'UPDATE users SET name = $1, updated_at = now() WHERE id = $2',
      [name || null, userId]
    );

    res.json({ message: 'Profile updated successfully', name: name || null });
  } catch (err) {
    logger.error({ err }, 'Error updating user profile');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /v1/auth/me - Archive account into past_users (retaining email) and remove active credentials
router.delete('/', authMiddleware, async (req, res) => {
  try {
    const userId = req.user?.sub;
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    // Fetch active user record and linked OAuth providers before removing credentials
    const userResult = await query(
      'SELECT id, email, name, email_verified, (mfa_secret IS NOT NULL) AS had_mfa, client_id, created_at FROM users WHERE id = $1',
      [userId]
    );

    if (userResult.rows.length === 0) {
      return res.status(404).json({ error: 'User not found' });
    }

    const user = userResult.rows[0];
    const oauthRes = await query(
      'SELECT DISTINCT provider FROM oauth_identities WHERE user_id = $1',
      [userId]
    );
    const providers: string[] = oauthRes.rows.map((r: any) => String(r.provider));
    const origin = req.header('Origin') || req.header('Referer') || null;
    const reason =
      typeof req.body?.reason === 'string' && req.body.reason.trim()
        ? req.body.reason.trim().slice(0, 200)
        : 'user_requested';

    // Guarantee past_users exists and retain email metadata permanently in Amygdala
    await ensurePastUsersTable();
    await query(
      `INSERT INTO past_users (
         original_user_id, client_id, email, name, email_verified, had_mfa,
         oauth_providers, original_created_at, deletion_reason, deleted_from_origin
       )
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
      [
        user.id,
        user.client_id || req.apiClient?.id || null,
        user.email,
        user.name || null,
        !!user.email_verified,
        !!user.had_mfa,
        providers,
        user.created_at || null,
        reason,
        origin,
      ]
    );

    // Revoke all refresh tokens and remove active login credentials
    await revokeAllUserTokens(userId);
    await query('DELETE FROM users WHERE id = $1', [userId]);

    clearRefreshCookie(req, res);
    logger.info({ userId, clientId: user.client_id, retainedEmail: true }, 'User archived to past_users and active account removed');
    res.json({
      message: 'Account deleted and moved to Past Users archive. Active credentials and sessions have been revoked.',
      archived: true,
    });
  } catch (err) {
    logger.error({ err }, 'Error archiving/deleting user account');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
