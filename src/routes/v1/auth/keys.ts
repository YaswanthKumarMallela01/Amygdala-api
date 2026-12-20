import { Router } from 'express';
import { z } from 'zod';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { query } from '../../../db/client';
import { env } from '../../../config/env';
import { generateRandomToken, hashToken } from '../../../utils/crypto';
import { logger } from '../../../utils/logger';

const router = Router();

const FREE_TIER_MAX_API_KEYS = 3;
const DEFAULT_UNLIMITED_EMAILS = ['yashwanthkumarmallela@gmail.com'];
const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function isUnlimitedKeyEmail(email?: string | null): boolean {
  if (!email) return false;
  const normalized = email.trim().toLowerCase();
  const configured = (env.UNLIMITED_API_KEY_EMAILS || '')
    .split(',')
    .map((e) => e.trim().toLowerCase())
    .filter(Boolean);
  return DEFAULT_UNLIMITED_EMAILS.includes(normalized) || configured.includes(normalized);
}

async function getUserKeyQuota(userId: string): Promise<{ unlimited: boolean; limit: number | null }> {
  const userResult = await query(
    'SELECT email, email_verified, client_id FROM users WHERE id = $1',
    [userId]
  );
  const user = userResult.rows[0];
  const isUnlimited =
    !!user &&
    isUnlimitedKeyEmail(user.email) &&
    (user.email_verified === true || user.client_id === null);

  return isUnlimited
    ? { unlimited: true, limit: null }
    : { unlimited: false, limit: FREE_TIER_MAX_API_KEYS };
}

const createKeySchema = z.object({
  name: z.string().min(1).max(50).default('Default App Key'),
  allowedOrigins: z.array(z.string()).default(['*'])
});

// GET /v1/auth/keys - List keys belonging to the authenticated user
router.get('/', authMiddleware, async (req, res) => {
  try {
    const userId = req.user?.sub;
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const [{ rows }, quota] = await Promise.all([
      query(
        'SELECT id, name, allowed_origins, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      ),
      getUserKeyQuota(userId)
    ]);

    res.json({ keys: rows, limit: quota.limit, unlimited: quota.unlimited });
  } catch (err) {
    logger.error({ err }, 'Error fetching API keys');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/keys - Create new API key (Free tier: 3 keys max; owner account: unlimited)
router.post('/', authMiddleware, validate(createKeySchema), async (req, res) => {
  try {
    const userId = req.user?.sub;
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const quota = await getUserKeyQuota(userId);

    if (!quota.unlimited && quota.limit !== null) {
      const countResult = await query(
        'SELECT COUNT(*) as count FROM api_clients WHERE user_id = $1',
        [userId]
      );
      const count = parseInt(countResult.rows[0].count, 10);

      if (count >= quota.limit) {
        return res.status(400).json({
          error: `Maximum limit of ${quota.limit} free API keys reached. Please delete an existing key before creating a new one.`
        });
      }
    }

    const { name, allowedOrigins } = req.body;
    const sanitizedOrigins = Array.isArray(allowedOrigins) && allowedOrigins.length > 0 ? allowedOrigins : ['*'];
    const rawApiKey = generateRandomToken();
    const apiKeyHash = hashToken(rawApiKey);

    const insertResult = await query(
      `INSERT INTO api_clients (name, api_key_hash, allowed_origins, user_id)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, allowed_origins, created_at`,
      [name, apiKeyHash, sanitizedOrigins, userId]
    );

    const newKeyRecord = insertResult.rows[0];

    logger.info({ userId, keyId: newKeyRecord.id, unlimited: quota.unlimited }, 'New user API key generated');

    res.status(201).json({
      apiKey: rawApiKey, // Returned once only!
      key: newKeyRecord,
      limit: quota.limit,
      unlimited: quota.unlimited,
      message: 'API Key generated successfully. Save this key now; it will not be displayed again.'
    });
  } catch (err) {
    logger.error({ err }, 'Error creating API key');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /v1/auth/keys/:id - Delete API key belonging to user
router.delete('/:id', authMiddleware, async (req, res) => {
  try {
    const userId = req.user?.sub;
    const keyId = req.params.id;

    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    if (!UUID_REGEX.test(keyId)) {
      return res.status(400).json({ error: 'Invalid API key ID format.' });
    }

    const deleteResult = await query(
      'DELETE FROM api_clients WHERE id = $1 AND user_id = $2 RETURNING id',
      [keyId, userId]
    );

    if (deleteResult.rows.length === 0) {
      return res.status(404).json({ error: 'API key not found or you do not have permission to delete it.' });
    }

    logger.info({ userId, keyId }, 'API key deleted');
    res.json({ message: 'API key deleted successfully.' });
  } catch (err) {
    logger.error({ err }, 'Error deleting API key');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
