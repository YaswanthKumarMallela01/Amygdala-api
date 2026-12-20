import { Router } from 'express';
import { z } from 'zod';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { query } from '../../../db/client';
import { generateRandomToken, hashToken } from '../../../utils/crypto';
import { logger } from '../../../utils/logger';
import { getUserKeyQuota, UUID_REGEX, isMissingColumnError } from '../../../utils/key-quota';
import { syncTurnstileDomains } from '../../../services/cloudflare.service';

const router = Router();

const createKeySchema = z.object({
  name: z.string().trim().min(1).max(60).default('Default App Key'),
  description: z.string().trim().max(300).optional(),
  environment: z.enum(['production', 'staging', 'development']).default('production'),
  allowedOrigins: z.array(z.string().trim().min(1)).default(['*'])
});

// GET /v1/auth/keys - List keys/projects belonging to the authenticated user
router.get('/', authMiddleware, async (req, res) => {
  try {
    const userId = req.user?.sub;
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }

    const quotaPromise = getUserKeyQuota(userId);
    let rows: any[];
    try {
      const result = await query(
        'SELECT id, name, description, environment, allowed_origins, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      );
      rows = result.rows;
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      // Graceful fallback if migration 006 hasn't been executed yet
      const result = await query(
        'SELECT id, name, allowed_origins, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      );
      rows = result.rows.map((r) => ({ ...r, description: null, environment: 'production' }));
    }

    const quota = await quotaPromise;
    res.json({ keys: rows, limit: quota.limit, unlimited: quota.unlimited });
  } catch (err) {
    logger.error({ err }, 'Error fetching API keys');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/keys - Create new API key / project workspace (Free tier: 3 max; owner: unlimited)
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

    const { name, description, environment, allowedOrigins } = req.body;
    const sanitizedOrigins = Array.isArray(allowedOrigins) && allowedOrigins.length > 0 ? allowedOrigins : ['*'];
    const rawApiKey = generateRandomToken();
    const apiKeyHash = hashToken(rawApiKey);

    let newKeyRecord: any;
    try {
      const insertResult = await query(
        `INSERT INTO api_clients (name, description, environment, api_key_hash, allowed_origins, user_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, name, description, environment, allowed_origins, created_at`,
        [name, description || null, environment || 'production', apiKeyHash, sanitizedOrigins, userId]
      );
      newKeyRecord = insertResult.rows[0];
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const insertResult = await query(
        `INSERT INTO api_clients (name, api_key_hash, allowed_origins, user_id)
         VALUES ($1, $2, $3, $4)
         RETURNING id, name, allowed_origins, created_at`,
        [name, apiKeyHash, sanitizedOrigins, userId]
      );
      newKeyRecord = {
        ...insertResult.rows[0],
        description: description || null,
        environment: environment || 'production'
      };
    }

    // Optionally auto-register explicit origins in Cloudflare Turnstile (non-blocking)
    syncTurnstileDomains(sanitizedOrigins).catch(() => {});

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
