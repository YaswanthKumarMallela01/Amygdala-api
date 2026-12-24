import { Router } from 'express';
import { z } from 'zod';
import ExcelJS from 'exceljs';
import { query } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { recordAuditEvent } from '../../../services/audit.service';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { generateRandomToken, hashToken } from '../../../utils/crypto';
import { getUserKeyQuota, UUID_REGEX, isMissingColumnError } from '../../../utils/key-quota';
import { syncTurnstileDomains } from '../../../services/cloudflare.service';
import { revokeTokenFamily, revokeAllUserTokens } from '../../../services/token.service';
import { ensureBlockingSchema } from '../../../services/block.service';
import {
  ensureSessionPolicySchema,
  getClientSessionTtlMinutes,
  expireStaleSessions,
  formatSessionTtlLabel,
  MIN_SESSION_TTL_MINUTES,
  MAX_SESSION_TTL_MINUTES,
  DEFAULT_SESSION_TTL_MINUTES,
} from '../../../services/session-policy.service';

import { ensureOtpSchema, ensurePendingSignupsSchema } from '../../../services/otp.service';
import {
  ensureCustomFieldsSchema,
  normalizeCustomFields,
  getProjectCustomFields,
  parseCustomDataObject,
} from '../../../services/custom-fields.service';

const customFieldSchema = z.object({
  key: z.string().trim().max(60).optional(),
  label: z.string().trim().min(1).max(80),
  type: z.enum(['text', 'number', 'phone', 'email', 'date', 'select']).default('text'),
  required: z.boolean().default(false),
  options: z.union([z.array(z.string()), z.string()]).optional(),
});

const projectSettingsSchema = z.object({
  sessionTtlMinutes: z.coerce.number().int().min(MIN_SESSION_TTL_MINUTES).max(MAX_SESSION_TTL_MINUTES),
  revokeExistingSessions: z.boolean().optional(),
  requireLoginOtp: z.boolean().optional(),
  requireSignupOtp: z.boolean().optional(),
  requireMfa: z.boolean().optional(),
  customFields: z.array(customFieldSchema).max(30).optional(),
});

const router = Router();

const createProjectSchema = z.object({
  name: z.string().trim().min(1).max(60),
  description: z.string().trim().max(300).optional(),
  environment: z.enum(['production', 'staging', 'development']).default('production'),
  allowedOrigins: z.array(z.string().trim().min(1)).default(['*']),
  customFields: z.array(customFieldSchema).max(30).optional(),
});

const blockUserSchema = z.object({
  reason: z.string().trim().max(250).optional(),
  scope: z.enum(['tenant', 'global']).optional(),
});

function formatIso(val: any): string {
  if (!val) return '';
  try {
    return new Date(val).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  } catch {
    return String(val);
  }
}

function styleExcelHeader(sheet: ExcelJS.Worksheet) {
  const row = sheet.getRow(1);
  row.font = { bold: true, color: { argb: 'FFE4EEEA' }, size: 11 };
  row.fill = {
    type: 'pattern',
    pattern: 'solid',
    fgColor: { argb: 'FF123B36' },
  };
  row.alignment = { vertical: 'middle', horizontal: 'left' };
  row.height = 24;
  sheet.views = [{ state: 'frozen', ySplit: 1 }];
  if (sheet.columnCount > 0) {
    sheet.autoFilter = {
      from: { row: 1, column: 1 },
      to: { row: 1, column: sheet.columnCount },
    };
  }
}

function sanitizeFilenamePart(name: string): string {
  return String(name || 'project')
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40) || 'project';
}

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
        'SELECT id, name, description, environment, allowed_origins, session_ttl_minutes, COALESCE(require_login_otp, false) AS require_login_otp, COALESCE(require_signup_otp, false) AS require_signup_otp, COALESCE(require_mfa, true) AS require_mfa, COALESCE(custom_fields, \'[]\'::jsonb) AS custom_fields, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      );
      projects = result.rows.map((r) => ({
        ...r,
        session_ttl_minutes: r.session_ttl_minutes || DEFAULT_SESSION_TTL_MINUTES,
        require_login_otp: !!r.require_login_otp,
        require_signup_otp: !!r.require_signup_otp,
        require_mfa: r.require_mfa !== false,
        custom_fields: getProjectCustomFields(r.custom_fields),
      }));
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const result = await query(
        'SELECT id, name, allowed_origins, created_at FROM api_clients WHERE user_id = $1 ORDER BY created_at DESC',
        [userId]
      );
      projects = result.rows.map((r) => ({
        ...r,
        description: null,
        environment: 'production',
        session_ttl_minutes: DEFAULT_SESSION_TTL_MINUTES,
        require_login_otp: false,
        require_signup_otp: false,
        require_mfa: true,
        custom_fields: [],
      }));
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

    const { name, description, environment, allowedOrigins, customFields } = req.body;
    const normalizedCustomFields = normalizeCustomFields(customFields);
    const sanitizedOrigins = Array.isArray(allowedOrigins) && allowedOrigins.length > 0 ? allowedOrigins : ['*'];
    const rawApiKey = generateRandomToken();
    const apiKeyHash = hashToken(rawApiKey);

    await ensureCustomFieldsSchema();
    let project: any;
    try {
      const insertResult = await query(
        `INSERT INTO api_clients (name, description, environment, api_key_hash, allowed_origins, user_id, custom_fields)
         VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb)
         RETURNING id, name, description, environment, allowed_origins, custom_fields, created_at`,
        [name, description || null, environment || 'production', apiKeyHash, sanitizedOrigins, userId, JSON.stringify(normalizedCustomFields)]
      );
      project = {
        ...insertResult.rows[0],
        custom_fields: getProjectCustomFields(insertResult.rows[0].custom_fields),
      };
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
        environment: environment || 'production',
        custom_fields: normalizedCustomFields,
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

    const users = await query(
      `SELECT u.id,
              u.email,
              COALESCE(NULLIF(TRIM(u.name), ''), (
                SELECT NULLIF(TRIM(s.user_name), '')
                FROM tenant_login_sessions s
                WHERE s.user_id = u.id AND s.client_id = $1 AND s.user_name IS NOT NULL AND TRIM(s.user_name) <> ''
                ORDER BY s.logged_in_at DESC
                LIMIT 1
              )) AS name,
              u.email_verified,
              (u.mfa_secret IS NOT NULL) AS mfa_enabled,
              COALESCE(u.is_blocked, false) AS is_blocked,
              u.blocked_at,
              u.blocked_reason,
              COALESCE(u.custom_data, '{}'::jsonb) AS custom_data,
              u.created_at,
              ARRAY(
                SELECT DISTINCT oi.provider
                FROM oauth_identities oi
                WHERE oi.user_id = u.id
                ORDER BY oi.provider
              ) AS oauth_providers,
              (
                SELECT MAX(s.logged_in_at)
                FROM tenant_login_sessions s
                WHERE s.user_id = u.id AND s.client_id = $1
              ) AS last_login_at
       FROM users u
       WHERE u.client_id = $1
       ORDER BY u.created_at DESC`,
      [projectId]
    );
    res.json({ users: users.rows });
  } catch (err) {
    if (isMissingColumnError(err)) {
      const users = await query(
        'SELECT id, email, name, created_at FROM users WHERE client_id = $1 ORDER BY created_at DESC',
        [projectId]
      );
      return res.json({ users: users.rows.map((u) => ({ ...u, is_blocked: false, oauth_providers: [] })) });
    }
    logger.error({ err }, 'Error fetching project users');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.post('/:id/users/:targetUserId/block', validate(blockUserSchema), async (req, res) => {
  const projectId = req.params.id;
  const targetUserId = req.params.targetUserId;
  const ownerId = req.user?.sub;

  if (!ownerId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId) || !UUID_REGEX.test(targetUserId)) {
    return res.status(400).json({ error: 'Invalid ID format' });
  }

  try {
    await ensureBlockingSchema();

    const ownership = await query('SELECT id, name FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, ownerId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const targetRes = await query(
      'SELECT id, email, name FROM users WHERE id = $1 AND client_id = $2',
      [targetUserId, projectId]
    );
    if (targetRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found in this project' });
    }
    const target = targetRes.rows[0];

    const ownerQuota = await getUserKeyQuota(ownerId);
    const ownerRes = await query('SELECT email FROM users WHERE id = $1', [ownerId]);
    const ownerEmail = String(ownerRes.rows[0]?.email || '').toLowerCase();

    // Only Amygdala platform owners can issue global blocks (affecting Amygdala console too).
    // Regular developers can only block within their own project tenant.
    const requestedScope = req.body?.scope;
    const effectiveScope: 'tenant' | 'global' =
      ownerQuota.unlimited && requestedScope !== 'tenant' ? 'global' : 'tenant';

    if (
      targetUserId === ownerId ||
      (effectiveScope === 'global' && ownerEmail && String(target.email).toLowerCase() === ownerEmail)
    ) {
      return res.status(400).json({ error: 'You cannot block your own administrator account.' });
    }

    const reason = typeof req.body?.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim()
      : 'Blocked by administrator in Amygdala';

    await query(
      `UPDATE users
       SET is_blocked = true, blocked_at = now(), blocked_reason = $1, tokens_revoked_at = now(), updated_at = now()
       WHERE id = $2 AND client_id = $3`,
      [reason, targetUserId, projectId]
    );

    await query(
      `INSERT INTO blocked_emails (email, client_id, scope, reason, blocked_by, blocked_at)
       VALUES ($1, $2, $3, $4, $5, now())
       ON CONFLICT (LOWER(email), COALESCE(client_id, '00000000-0000-0000-0000-000000000000'), scope)
       DO UPDATE SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by, blocked_at = now()`,
      [target.email, projectId, effectiveScope, reason, ownerId]
    );

    // Revoke all project sessions and tokens for the blocked user
    await query(
      "UPDATE tenant_login_sessions SET status = 'revoked' WHERE user_id = $1 AND client_id = $2",
      [targetUserId, projectId]
    );
    await revokeAllUserTokens(targetUserId);

    // If global block (platform owner), also block and revoke matching Amygdala console account
    if (effectiveScope === 'global') {
      const consoleUsers = await query(
        'SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL AND id <> $2',
        [target.email, ownerId]
      );
      for (const cu of consoleUsers.rows) {
        await query(
          `UPDATE users
           SET is_blocked = true, blocked_at = now(), blocked_reason = $1, tokens_revoked_at = now(), updated_at = now()
           WHERE id = $2`,
          [reason, cu.id]
        );
        await revokeAllUserTokens(cu.id);
      }
    }

    logger.info({ ownerId, projectId, targetUserId, scope: effectiveScope }, 'User blocked by Amygdala');
    res.json({
      message: effectiveScope === 'global'
        ? 'This user has been blocked on both your project and Amygdala. All active sessions were revoked.'
        : 'This user has been blocked on this project. All active sessions were revoked.',
      blocked: true,
      scope: effectiveScope,
      reason,
    });
  } catch (err) {
    logger.error({ err }, 'Error blocking project user');
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.post('/:id/users/:targetUserId/unblock', async (req, res) => {
  const projectId = req.params.id;
  const targetUserId = req.params.targetUserId;
  const ownerId = req.user?.sub;

  if (!ownerId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId) || !UUID_REGEX.test(targetUserId)) {
    return res.status(400).json({ error: 'Invalid ID format' });
  }

  try {
    await ensureBlockingSchema();

    const ownership = await query('SELECT id FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, ownerId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    const targetRes = await query(
      'SELECT id, email FROM users WHERE id = $1 AND client_id = $2',
      [targetUserId, projectId]
    );
    if (targetRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found in this project' });
    }
    const target = targetRes.rows[0];
    const ownerQuota = await getUserKeyQuota(ownerId);

    await query(
      `UPDATE users
       SET is_blocked = false, blocked_at = NULL, blocked_reason = NULL, tokens_revoked_at = NULL, updated_at = now()
       WHERE id = $1 AND client_id = $2`,
      [targetUserId, projectId]
    );

    if (ownerQuota.unlimited) {
      await query(
        `DELETE FROM blocked_emails
         WHERE LOWER(email) = LOWER($1) AND (client_id = $2 OR scope = 'global')`,
        [target.email, projectId]
      );
      await query(
        `UPDATE users
         SET is_blocked = false, blocked_at = NULL, blocked_reason = NULL, tokens_revoked_at = NULL, updated_at = now()
         WHERE LOWER(email) = LOWER($1) AND client_id IS NULL`,
        [target.email]
      );
    } else {
      await query(
        `DELETE FROM blocked_emails
         WHERE LOWER(email) = LOWER($1) AND client_id = $2 AND scope = 'tenant'`,
        [target.email, projectId]
      );
    }

    logger.info({ ownerId, projectId, targetUserId }, 'User unblocked');
    res.json({
      message: 'User unblocked successfully. They can sign in again.',
      blocked: false,
    });
  } catch (err) {
    logger.error({ err }, 'Error unblocking project user');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/projects/:id/users/:targetUserId/disable-mfa - Disable/reset TOTP MFA for a specific user in this project
router.post('/:id/users/:targetUserId/disable-mfa', async (req, res) => {
  const projectId = req.params.id;
  const targetUserId = req.params.targetUserId;
  const ownerId = req.user?.sub;

  if (!ownerId) return res.status(401).json({ error: 'Unauthorized' });
  if (!UUID_REGEX.test(projectId) || !UUID_REGEX.test(targetUserId)) {
    return res.status(400).json({ error: 'Invalid ID format' });
  }

  try {
    const ownership = await query('SELECT id, name FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, ownerId]);
    if (ownership.rows.length === 0) return res.status(403).json({ error: 'Forbidden' });

    const updated = await query(
      `UPDATE users
       SET mfa_secret = NULL,
           mfa_pending_secret = NULL,
           mfa_last_verified_step = NULL,
           mfa_enabled_at = NULL,
           updated_at = now()
       WHERE id = $1 AND client_id = $2
       RETURNING id, email`,
      [targetUserId, projectId]
    );
    if (updated.rows.length === 0) return res.status(404).json({ error: 'User not found in this project' });
    await query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [targetUserId]).catch(() => {});
    await recordAuditEvent({
      req,
      eventType: 'project.user_mfa_disabled',
      actorUserId: ownerId ?? null,
      targetUserId,
      clientId: projectId,
      outcome: 'success',
    });

    logger.info({ ownerId, projectId, targetUserId }, 'Project user TOTP MFA disabled by project owner');
    res.json({
      message: 'Authenticator (TOTP) MFA disabled for this user.',
      mfaEnabled: false,
      userId: targetUserId,
    });
  } catch (err) {
    logger.error({ err }, 'Error disabling project user MFA');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// PATCH /v1/auth/projects/:id/settings - Update per-project session auto-expiry policy (1 min to 365 days)
router.patch('/:id/settings', validate(projectSettingsSchema), async (req, res) => {
  const projectId = req.params.id;
  const userId = req.user?.sub;

  if (!userId) return res.status(401).json({ error: 'Unauthorized' });
  if (!UUID_REGEX.test(projectId)) return res.status(400).json({ error: 'Invalid project ID format' });

  try {
    await ensureSessionPolicySchema();
    await ensureOtpSchema();
    await ensurePendingSignupsSchema();
    await ensureCustomFieldsSchema();

    const ownership = await query('SELECT id, name FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) return res.status(403).json({ error: 'Forbidden' });

    const { sessionTtlMinutes, revokeExistingSessions, requireLoginOtp, requireSignupOtp, requireMfa, customFields } = req.body;
    const normalizedCustomFields = Array.isArray(customFields) ? normalizeCustomFields(customFields) : undefined;
    const updates: string[] = ['session_ttl_minutes = $1'];
    const params: any[] = [sessionTtlMinutes];
    if (typeof requireLoginOtp === 'boolean') {
      params.push(requireLoginOtp);
      updates.push(`require_login_otp = $${params.length}`);
    }
    if (typeof requireSignupOtp === 'boolean') {
      params.push(requireSignupOtp);
      updates.push(`require_signup_otp = $${params.length}`);
    }
    if (typeof requireMfa === 'boolean') {
      params.push(requireMfa);
      updates.push(`require_mfa = $${params.length}`);
    }
    if (normalizedCustomFields !== undefined) {
      params.push(JSON.stringify(normalizedCustomFields));
      updates.push(`custom_fields = $${params.length}::jsonb`);
    }
    params.push(projectId, userId);
    await query(
      `UPDATE api_clients SET ${updates.join(', ')} WHERE id = $${params.length - 1} AND user_id = $${params.length}`,
      params
    );

    let revokedCount = 0;
    if (revokeExistingSessions) {
      const activeRes = await query(
        "UPDATE tenant_login_sessions SET status = 'revoked', revoke_reason = 'manual_revoked', last_active_at = now() WHERE client_id = $1 AND status = 'active' RETURNING user_id, family_id",
        [projectId]
      );
      revokedCount = activeRes.rows.length;
      for (const row of activeRes.rows) {
        if (row.family_id) {
          await revokeTokenFamily(row.family_id);
        } else if (row.user_id) {
          await revokeAllUserTokens(row.user_id);
        }
      }
    } else {
      // Re-anchor existing active sessions' expires_at to logged_in_at + new TTL,
      // immediately expiring any sessions older than the newly configured duration.
      const cappedRes = await query(
        `UPDATE tenant_login_sessions
         SET expires_at = logged_in_at + make_interval(mins => $1)
         WHERE client_id = $2 AND status = 'active'
         RETURNING id, family_id, expires_at`,
        [sessionTtlMinutes, projectId]
      );
      for (const row of cappedRes.rows) {
        if (row.family_id && row.expires_at) {
          await query(
            'UPDATE refresh_tokens SET expires_at = $1 WHERE family_id = $2 AND revoked = false',
            [row.expires_at, row.family_id]
          );
        }
      }
      await expireStaleSessions(projectId);
    }

    const label = formatSessionTtlLabel(sessionTtlMinutes);
    logger.info({ userId, projectId, sessionTtlMinutes, revokeExistingSessions: !!revokeExistingSessions }, 'Project session expiry updated');
    res.json({
      message: revokeExistingSessions
        ? `Session auto-expiry set to ${label} and ${revokedCount} active session(s) revoked.`
        : `Session auto-expiry set to ${label}. Past sessions exceeding this limit were expired.`,
      projectName: ownership.rows[0].name,
      sessionTtlMinutes,
      requireLoginOtp: typeof requireLoginOtp === 'boolean' ? requireLoginOtp : undefined,
      requireSignupOtp: typeof requireSignupOtp === 'boolean' ? requireSignupOtp : undefined,
      requireMfa: typeof requireMfa === 'boolean' ? requireMfa : undefined,
      customFields: normalizedCustomFields,
      label,
      revokedCount,
    });
  } catch (err) {
    logger.error({ err }, 'Error updating project settings');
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

    // Automatically expire timed-out sessions and older duplicate logins on the same device
    await expireStaleSessions(projectId);
    const sessionTtlMinutes = await getClientSessionTtlMinutes(projectId);

    try {
      const sessions = await query(
        `SELECT s.id,
                s.client_id,
                s.user_id,
                s.user_email,
                COALESCE(NULLIF(TRIM(s.user_name), ''), u.name) AS user_name,
                s.ip_address,
                s.device_info,
                s.logged_in_at,
                s.last_active_at,
                s.expires_at,
                s.status,
                s.family_id,
                COALESCE(u.is_blocked, false) AS user_is_blocked,
                u.blocked_reason AS user_blocked_reason,
                ARRAY(
                  SELECT DISTINCT oi.provider
                  FROM oauth_identities oi
                  WHERE oi.user_id = s.user_id
                  ORDER BY oi.provider
                ) AS oauth_providers
         FROM tenant_login_sessions s
         LEFT JOIN users u ON u.id = s.user_id
         WHERE s.client_id = $1
         ORDER BY s.logged_in_at DESC
         LIMIT 200`,
        [projectId]
      );
      return res.json({ sessions: sessions.rows, sessionTtlMinutes });
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const sessions = await query(
        'SELECT * FROM tenant_login_sessions WHERE client_id = $1 ORDER BY logged_in_at DESC LIMIT 200',
        [projectId]
      );
      return res.json({ sessions: sessions.rows, sessionTtlMinutes });
    }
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

    const sessRes = await query(
      'SELECT id, user_id, family_id FROM tenant_login_sessions WHERE id = $1 AND client_id = $2',
      [sessionId, projectId]
    );
    if (sessRes.rows.length === 0) {
      return res.status(404).json({ error: 'Session not found' });
    }
    const session = sessRes.rows[0];

    await query(
      'UPDATE tenant_login_sessions SET status = $1, revoke_reason = $2, last_active_at = now() WHERE id = $3 AND client_id = $4',
      ['revoked', 'manual_revoked', sessionId, projectId]
    ).catch(() =>
      query(
        'UPDATE tenant_login_sessions SET status = $1, last_active_at = now() WHERE id = $2 AND client_id = $3',
        ['revoked', sessionId, projectId]
      )
    );

    if (session.family_id) {
      // Exact per-session revocation: invalidates both refresh token family AND active RS256 access tokens carrying sid
      await revokeTokenFamily(session.family_id);
    } else {
      // Legacy session recorded before family_id linking: revoke all active tokens for this user so revocation takes effect immediately
      await query(
        "UPDATE tenant_login_sessions SET status = 'revoked' WHERE user_id = $1 AND client_id = $2 AND family_id IS NULL",
        [session.user_id, projectId]
      );
      await revokeAllUserTokens(session.user_id);
    }

    logger.info(
      { userId, projectId, sessionId, targetUserId: session.user_id, linkedFamily: !!session.family_id },
      'Tenant session revoked and active tokens invalidated'
    );
    res.json({
      message: session.family_id
        ? 'Session revoked. Refresh tokens and active access tokens for this session have been invalidated.'
        : 'Legacy session revoked. All active tokens for this user have been invalidated immediately.',
      revoked: true,
      mode: session.family_id ? 'session' : 'user-legacy',
    });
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
                oauth_providers, original_created_at, deleted_at, deletion_reason, deleted_from_origin,
                COALESCE(custom_data, '{}'::jsonb) AS custom_data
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
    const ownership = await query('SELECT id, name FROM api_clients WHERE id = $1 AND user_id = $2', [projectId, userId]);
    if (ownership.rows.length === 0) {
      return res.status(403).json({ error: 'Forbidden' });
    }

    await expireStaleSessions(projectId);
    const sessionTtlMinutes = await getClientSessionTtlMinutes(projectId);

    let requireLoginOtp = false;
    let requireSignupOtp = false;
    let requireMfa = true;
    let customFields: any[] = [];
    try {
      const flagRes = await query(
        "SELECT COALESCE(require_login_otp, false) AS require_login_otp, COALESCE(require_signup_otp, false) AS require_signup_otp, COALESCE(require_mfa, true) AS require_mfa, COALESCE(custom_fields, '[]'::jsonb) AS custom_fields FROM api_clients WHERE id = $1",
        [projectId]
      );
      if (flagRes.rows.length > 0) {
        requireLoginOtp = !!flagRes.rows[0].require_login_otp;
        requireSignupOtp = !!flagRes.rows[0].require_signup_otp;
        requireMfa = flagRes.rows[0].require_mfa !== false;
        customFields = getProjectCustomFields(flagRes.rows[0].custom_fields);
      }
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
    }

    const totalUsersResult = await query('SELECT COUNT(*) FROM users WHERE client_id = $1', [projectId]);
    const totalUsers = parseInt(totalUsersResult.rows[0].count, 10);

    let blockedUsers = 0;
    try {
      const blockedRes = await query('SELECT COUNT(*) FROM users WHERE client_id = $1 AND is_blocked = true', [projectId]);
      blockedUsers = parseInt(blockedRes.rows[0].count, 10);
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
    }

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

    res.json({
      projectName: ownership.rows[0].name,
      totalUsers,
      blockedUsers,
      activeSessions,
      loginsToday,
      totalPastUsers,
      sessionTtlMinutes,
      requireLoginOtp,
      requireSignupOtp,
      requireMfa,
      customFields,
    });
  } catch (err) {
    logger.error({ err }, 'Error fetching project stats');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /v1/auth/projects/:id/export.xlsx - Export all project users, sessions, past users, and blocked users to Excel
router.get('/:id/export.xlsx', async (req, res) => {
  const projectId = req.params.id;
  const userId = req.user?.sub;

  if (!userId) {
    return res.status(401).json({ error: 'Unauthorized' });
  }
  if (!UUID_REGEX.test(projectId)) {
    return res.status(400).json({ error: 'Invalid project ID format' });
  }

  try {
    let project: any;
    try {
      const ownRes = await query(
        "SELECT id, name, description, environment, allowed_origins, COALESCE(custom_fields, '[]'::jsonb) AS custom_fields, created_at FROM api_clients WHERE id = $1 AND user_id = $2",
        [projectId, userId]
      );
      if (ownRes.rows.length === 0) return res.status(403).json({ error: 'Forbidden' });
      project = ownRes.rows[0];
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const ownRes = await query(
        'SELECT id, name, allowed_origins, created_at FROM api_clients WHERE id = $1 AND user_id = $2',
        [projectId, userId]
      );
      if (ownRes.rows.length === 0) return res.status(403).json({ error: 'Forbidden' });
      project = { ...ownRes.rows[0], description: null, environment: 'production' };
    }

    let usersRows: any[] = [];
    try {
      const uRes = await query(
        `SELECT u.id,
                u.email,
                COALESCE(NULLIF(TRIM(u.name), ''), (
                  SELECT NULLIF(TRIM(s.user_name), '')
                  FROM tenant_login_sessions s
                  WHERE s.user_id = u.id AND s.client_id = $1 AND s.user_name IS NOT NULL AND TRIM(s.user_name) <> ''
                  ORDER BY s.logged_in_at DESC
                  LIMIT 1
                )) AS name,
                u.email_verified,
                (u.mfa_secret IS NOT NULL) AS mfa_enabled,
                COALESCE(u.is_blocked, false) AS is_blocked,
                u.blocked_at,
                u.blocked_reason,
                COALESCE(u.custom_data, '{}'::jsonb) AS custom_data,
                u.created_at,
                ARRAY(SELECT DISTINCT oi.provider FROM oauth_identities oi WHERE oi.user_id = u.id ORDER BY oi.provider) AS oauth_providers,
                (SELECT MAX(s.logged_in_at) FROM tenant_login_sessions s WHERE s.user_id = u.id AND s.client_id = $1) AS last_login_at,
                (SELECT COUNT(*)::int FROM tenant_login_sessions s WHERE s.user_id = u.id AND s.client_id = $1) AS total_logins
         FROM users u
         WHERE u.client_id = $1
         ORDER BY u.created_at DESC`,
        [projectId]
      );
      usersRows = uRes.rows;
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const uRes = await query(
        'SELECT id, email, name, email_verified, (mfa_secret IS NOT NULL) AS mfa_enabled, created_at FROM users WHERE client_id = $1 ORDER BY created_at DESC',
        [projectId]
      );
      usersRows = uRes.rows.map((u) => ({ ...u, is_blocked: false, oauth_providers: [], total_logins: 0 }));
    }

    await expireStaleSessions(projectId);

    let sessionRows: any[] = [];
    try {
      const sRes = await query(
        `SELECT s.id,
                s.user_email,
                COALESCE(NULLIF(TRIM(s.user_name), ''), u.name) AS user_name,
                s.ip_address,
                s.device_info,
                s.logged_in_at,
                s.last_active_at,
                s.expires_at,
                s.status,
                s.family_id,
                COALESCE(u.is_blocked, false) AS user_is_blocked,
                ARRAY(SELECT DISTINCT oi.provider FROM oauth_identities oi WHERE oi.user_id = s.user_id ORDER BY oi.provider) AS oauth_providers
         FROM tenant_login_sessions s
         LEFT JOIN users u ON u.id = s.user_id
         WHERE s.client_id = $1
         ORDER BY s.logged_in_at DESC`,
        [projectId]
      );
      sessionRows = sRes.rows;
    } catch (err) {
      if (!isMissingColumnError(err)) throw err;
      const sRes = await query(
        'SELECT * FROM tenant_login_sessions WHERE client_id = $1 ORDER BY logged_in_at DESC',
        [projectId]
      );
      sessionRows = sRes.rows;
    }

    let pastRows: any[] = [];
    try {
      const pRes = await query(
        `SELECT original_user_id, email, name, email_verified, had_mfa, oauth_providers,
                original_created_at, deleted_at, deletion_reason, deleted_from_origin,
                COALESCE(custom_data, '{}'::jsonb) AS custom_data
         FROM past_users
         WHERE client_id = $1
         ORDER BY deleted_at DESC`,
        [projectId]
      );
      pastRows = pRes.rows;
    } catch (err: any) {
      if (err?.code !== '42P01') throw err;
    }

    let blockedRows: any[] = [];
    try {
      const bRes = await query(
        `SELECT email, scope, reason, blocked_at
         FROM blocked_emails
         WHERE client_id = $1 OR scope = 'global'
         ORDER BY blocked_at DESC`,
        [projectId]
      );
      blockedRows = bRes.rows;
    } catch (err: any) {
      if (err?.code !== '42P01' && !isMissingColumnError(err)) throw err;
    }

    const workbook = new ExcelJS.Workbook();
    workbook.creator = 'Amygdala Auth';
    workbook.created = new Date();

    const overview = workbook.addWorksheet('Overview');
    overview.columns = [
      { header: 'Metric', key: 'metric', width: 28 },
      { header: 'Value', key: 'value', width: 52 },
    ];
    overview.addRows([
      { metric: 'Project Name', value: project.name },
      { metric: 'Project ID', value: project.id },
      { metric: 'Environment', value: project.environment || 'production' },
      { metric: 'Allowed Origins', value: (project.allowed_origins || []).join(', ') },
      { metric: 'Exported At', value: formatIso(new Date()) },
      { metric: 'Total Active/Registered Users', value: usersRows.length },
      { metric: 'Blocked Users', value: usersRows.filter((u) => u.is_blocked).length },
      { metric: 'Active Sessions', value: sessionRows.filter((s) => s.status === 'active').length },
      { metric: 'Total Login Sessions', value: sessionRows.length },
      { metric: 'Past (Deleted) Users', value: pastRows.length },
      { metric: 'Blocked Emails Registry', value: blockedRows.length },
    ]);
    styleExcelHeader(overview);

    const customFieldDefs = getProjectCustomFields(project.custom_fields);
    const customExcelCols = customFieldDefs.map((f) => ({
      header: f.label,
      key: `cf_${f.key}`,
      width: 24,
    }));

    const usersSheet = workbook.addWorksheet('Users');
    usersSheet.columns = [
      { header: 'Name', key: 'name', width: 24 },
      { header: 'Email', key: 'email', width: 32 },
      { header: 'Auth Provider(s)', key: 'providers', width: 18 },
      { header: 'Status', key: 'status', width: 12 },
      { header: 'Blocked At', key: 'blockedAt', width: 22 },
      { header: 'Blocked Reason', key: 'blockedReason', width: 30 },
      { header: 'Email Verified', key: 'verified', width: 14 },
      { header: 'MFA Enabled', key: 'mfa', width: 13 },
      { header: 'Total Logins', key: 'totalLogins', width: 13 },
      { header: 'Last Login', key: 'lastLogin', width: 22 },
      { header: 'Joined At', key: 'joinedAt', width: 22 },
      ...customExcelCols,
      { header: 'User ID', key: 'id', width: 38 },
    ];
    usersRows.forEach((u) => {
      const providers = Array.isArray(u.oauth_providers) && u.oauth_providers.length > 0
        ? u.oauth_providers.join(', ')
        : 'email/password';
      const cd = parseCustomDataObject(u.custom_data);
      const cfValues: Record<string, any> = {};
      customFieldDefs.forEach((f) => {
        cfValues[`cf_${f.key}`] = cd[f.key] ?? '';
      });
      usersSheet.addRow({
        name: u.name || '',
        email: u.email,
        providers,
        status: u.is_blocked ? 'Blocked' : 'Active',
        blockedAt: formatIso(u.blocked_at),
        blockedReason: u.blocked_reason || '',
        verified: u.email_verified ? 'Yes' : 'No',
        mfa: u.mfa_enabled ? 'Yes' : 'No',
        totalLogins: u.total_logins ?? 0,
        lastLogin: formatIso(u.last_login_at),
        joinedAt: formatIso(u.created_at),
        ...cfValues,
        id: u.id,
      });
    });
    styleExcelHeader(usersSheet);

    const sessionsSheet = workbook.addWorksheet('Login Sessions');
    sessionsSheet.columns = [
      { header: 'Name', key: 'name', width: 24 },
      { header: 'Email', key: 'email', width: 32 },
      { header: 'Auth Provider(s)', key: 'providers', width: 18 },
      { header: 'Session Status', key: 'status', width: 14 },
      { header: 'User Blocked', key: 'blocked', width: 13 },
      { header: 'IP Address', key: 'ip', width: 18 },
      { header: 'Device / Browser / OS', key: 'device', width: 48 },
      { header: 'Logged In At', key: 'loggedIn', width: 22 },
      { header: 'Last Active At', key: 'lastActive', width: 22 },
      { header: 'Expires At', key: 'expiresAt', width: 22 },
      { header: 'Session ID', key: 'id', width: 38 },
      { header: 'Family ID', key: 'familyId', width: 38 },
    ];
    sessionRows.forEach((s) => {
      const providers = Array.isArray(s.oauth_providers) && s.oauth_providers.length > 0
        ? s.oauth_providers.join(', ')
        : 'email/password';
      sessionsSheet.addRow({
        name: s.user_name || '',
        email: s.user_email,
        providers,
        status: s.status,
        blocked: s.user_is_blocked ? 'Yes' : 'No',
        ip: s.ip_address || '',
        device: s.device_info || '',
        loggedIn: formatIso(s.logged_in_at),
        lastActive: formatIso(s.last_active_at),
        expiresAt: formatIso(s.expires_at),
        id: s.id,
        familyId: s.family_id || '',
      });
    });
    styleExcelHeader(sessionsSheet);

    const pastSheet = workbook.addWorksheet('Past Users');
    pastSheet.columns = [
      { header: 'Name', key: 'name', width: 24 },
      { header: 'Retained Email', key: 'email', width: 32 },
      { header: 'Providers', key: 'providers', width: 18 },
      { header: 'Email Verified', key: 'verified', width: 14 },
      { header: 'Had MFA', key: 'mfa', width: 10 },
      { header: 'Joined At', key: 'joinedAt', width: 22 },
      { header: 'Deleted At', key: 'deletedAt', width: 22 },
      { header: 'Deletion Reason', key: 'reason', width: 24 },
      { header: 'Origin', key: 'origin', width: 30 },
      ...customExcelCols,
      { header: 'Original User ID', key: 'origId', width: 38 },
    ];
    pastRows.forEach((u) => {
      const cd = parseCustomDataObject(u.custom_data);
      const cfValues: Record<string, any> = {};
      customFieldDefs.forEach((f) => {
        cfValues[`cf_${f.key}`] = cd[f.key] ?? '';
      });
      pastSheet.addRow({
        name: u.name || '',
        email: u.email,
        providers: Array.isArray(u.oauth_providers) && u.oauth_providers.length > 0 ? u.oauth_providers.join(', ') : 'email/password',
        verified: u.email_verified ? 'Yes' : 'No',
        mfa: u.had_mfa ? 'Yes' : 'No',
        joinedAt: formatIso(u.original_created_at),
        deletedAt: formatIso(u.deleted_at),
        reason: u.deletion_reason || '',
        origin: u.deleted_from_origin || '',
        ...cfValues,
        origId: u.original_user_id || '',
      });
    });
    styleExcelHeader(pastSheet);

    const blockedSheet = workbook.addWorksheet('Blocked Emails');
    blockedSheet.columns = [
      { header: 'Email', key: 'email', width: 34 },
      { header: 'Scope', key: 'scope', width: 12 },
      { header: 'Reason', key: 'reason', width: 40 },
      { header: 'Blocked At', key: 'blockedAt', width: 22 },
    ];
    blockedRows.forEach((b) => {
      blockedSheet.addRow({
        email: b.email,
        scope: b.scope,
        reason: b.reason || '',
        blockedAt: formatIso(b.blocked_at),
      });
    });
    styleExcelHeader(blockedSheet);

    const buffer = await workbook.xlsx.writeBuffer();
    const datePart = new Date().toISOString().slice(0, 10);
    const filename = `amygdala-${sanitizeFilenamePart(project.name)}-${datePart}.xlsx`;

    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', `attachment; filename="${filename}"`);
    res.send(Buffer.from(buffer));
  } catch (err) {
    logger.error({ err }, 'Error exporting project Excel workbook');
    res.status(500).json({ error: 'Failed to export project data' });
  }
});

export default router;
