import { Router } from 'express';
import { z } from 'zod';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { generateRandomToken, hashToken } from '../../../utils/crypto';
import { getUserKeyQuota, UUID_REGEX, isMissingColumnError } from '../../../utils/key-quota';
import { syncTurnstileDomains } from '../../../services/cloudflare.service';

const router = Router();

const createProjectSchema = z.object({
  name: z.string().trim().min(1).max(60),
  description: z.string().trim().max(300).optional(),
  environment: z.enum(['production', 'staging', 'development']).default('production'),
  allowedOrigins: z.array(z.string().trim().min(1)).default(['*'])
});

router.use(authMiddleware);

// GET /v1/auth/projects - List all projects (isolated tenant workspaces) owned by the authenticated developer
router.get('/', async (req, res) => {
  const userId = req.user?.sub;
  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  try {
    const quotaPromise = getUserKeyQuota(userId);
    let projects: any[];
    try {
      const result = await query(
        'SELECT id, name, description, environment, allowed_origins, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      );
      projects = result.rows;
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const result = await query(
        'SELECT id, name, allowed_origins, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      );
      projects = result.rows.map((r) => ({ ...r, description: null, environment: 'production' }));
    }

    const quota = await quotaPromise;
    res.json({ projects, limit: quota.limit, unlimited: quota.unlimited });
  } catch (err) {
    logger.error({ err }, 'Error listing projects');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/projects - Create a new isolated project workspace and initial API key
router.post('/', validate(createProjectSchema), async (req, res) => {
  const userId = req.user?.sub;
  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }

  try {
    const quota = await getUserKeyQuota(userId);
    if (!quota.unlimited && quota.limit !== null) {
      const countResult = await query(
        'SELECT COUNT(*) as count FROM api_clients WHERE user_id = $1',
        [userId]
      );
      const count = parseInt(countResult.rows[0].count, 10);
      if (count >= quota.limit) {
        return res.status(400).json({
          error: `Maximum limit of ${quota.limit} free projects / API keys reached. Please delete an existing project before creating a new one.`
        });
      }
    }

    const { name, description, environment, allowedOrigins } = req.body;
    const sanitizedOrigins = Array.isArray(allowedOrigins) && allowedOrigins.length > 0 ? allowedOrigins : ['*'];
    const rawApiKey = generateRandomToken();
    const apiKeyHash = hashToken(rawApiKey);

    let project: any;
    try {
      const insertResult = await query(
        `INSERT INTO api_clients (name, description, environment, api_key_hash, allowed_origins, user_id)
         VALUES ($1, $2, $3, $4, $5, $6)
         RETURNING id, name, description, environment, allowed_origins, created_at`,
        [name, description || null, environment || 'production', apiKeyHash, sanitizedOrigins, userId]
      );
      project = insertResult.rows[0];
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const insertResult = await query(
        `INSERT INTO api_clients (name, api_key_hash, allowed_origins, user_id)
         VALUES ($1, $2, $3, $4)
         RETURNING id, name, allowed_origins, created_at`,
        [name, apiKeyHash, sanitizedOrigins, userId]
      );
      project = {
        ...insertResult.rows[0],
        description: description || null,
        environment: environment || 'production'
      };
    }

    // Optionally auto-register explicit origins in Cloudflare Turnstile (non-blocking)
    syncTurnstileDomains(sanitizedOrigins).catch(() => {});

    logger.info({ userId, projectId: project.id, environment: project.environment }, 'New project workspace created');

    res.status(201).json({
      project,
      key: project,
      apiKey: rawApiKey, // Returned once only!
      limit: quota.limit,
      unlimited: quota.unlimited,
      message: 'Project created successfully. Save the API key now; it will not be displayed again.'
    });
  } catch (err) {
    logger.error({ err }, 'Error creating project');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/:id/users', async (req, res) => {
  const projectId = req.params.id;
  const userId = req.user?.sub;

  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID format' });
  }

  try {
    const ownership = await query('SELECT id FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const users = await query('SELECT id, email, name, created_at FROM users WHERE client_id = $1 ORDER BY created_at DESC', [projectId]);
    res.json({ users: users.rows });
  } catch (err) {
    logger.error({ err }, 'Error fetching project users');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/:id/sessions', async (req, res) => {
  const projectId = req.params.id;
  const userId = req.user?.sub;

  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID format' });
  }

  try {
    const ownership = await query('SELECT id FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const sessions = await query('SELECT * FROM tenant_login_sessions WHERE client_id = $1 ORDER BY logged_in_at DESC LIMIT 100', [projectId]);
    res.json({ sessions: sessions.rows });
  } catch (err) {
    logger.error({ err }, 'Error fetching project sessions');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.delete('/:id/sessions/:sessionId', async (req, res) => {
  const projectId = req.params.id;
  const sessionId = req.params.sessionId;
  const userId = req.user?.sub;

  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId) || !UUID_REGEX.test(sessionId)) {
    return res.status(400).json({ error: 'Invalid ID format' });
  }

  try {
    const ownership = await query('SELECT id FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    await query('UPDATE tenant_login_sessions SET status = $1 WHERE id = $2 AND client_id = $3', ['revoked', sessionId, projectId]);
    res.json({ message: 'Session revoked' });
  } catch (err) {
    logger.error({ err }, 'Error revoking session');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/:id/past-users', async (req, res) => {
  const projectId = req.params.id;
  const userId = req.user?.sub;

  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID format' });
  }

  try {
    const ownership = await query('SELECT id FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    try {
      const result = await query(
        `SELECT id, original_user_id, email, name, email_verified, had_mfa,
                oauth_providers, original_created_at, deleted_at, deletion_reason, deleted_from_origin
         FROM past_users
         WHERE client_id = $1
         ORDER BY deleted_at DESC
         LIMIT 200`,
        [projectId]
      );
      return res.json({ pastUsers: result.rows });
    } catch (err: any) {
      if (err?.code === '42P01') {
        return res.json({ pastUsers: [] });
      }
      throw err;
    }
  } catch (err) {
    logger.error({ err }, 'Error fetching past users');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.get('/:id/stats', async (req, res) => {
  const projectId = req.params.id;
  const userId = req.user?.sub;

  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID format' });
  }

  try {
    const ownership = await query('SELECT id FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const totalUsersResult = await query('SELECT COUNT(*) FROM users WHERE client_id = $1', [projectId]);
    const totalUsers = parseInt(totalUsersResult.rows[0].count, 10);

    const activeSessionsResult = await query('SELECT COUNT(*) FROM tenant_login_sessions WHERE client_id = $1 AND status = $2', [projectId, 'active']);
    const activeSessions = parseInt(activeSessionsResult.rows[0].count, 10);

    const loginsTodayResult = await query('SELECT COUNT(*) FROM tenant_login_sessions WHERE client_id = $1 AND logged_in_at >= CURRENT_DATE', [projectId]);
    const loginsToday = parseInt(loginsTodayResult.rows[0].count, 10);

    let totalPastUsers = 0;
    try {
      const pastResult = await query('SELECT COUNT(*) FROM past_users WHERE client_id = $1', [projectId]);
      totalPastUsers = parseInt(pastResult.rows[0].count, 10);
    } catch (err: any) {
      if (err?.code !== '42P01') throw err;
    }

    res.json({ totalUsers, activeSessions, loginsToday, totalPastUsers });
  } catch (err) {
    logger.error({ err }, 'Error fetching project stats');
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
