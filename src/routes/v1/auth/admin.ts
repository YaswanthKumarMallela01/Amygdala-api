import { Router, Request, Response, NextFunction } from 'express';
import { z } from 'zod';
import ExcelJS from 'exceljs';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { query, withTransaction } from '../../../db/client';
import { logger } from '../../../utils/logger';
import { recordAuditEvent } from '../../../services/audit.service';
import { getUserKeyQuota, UUID_REGEX, isMissingColumnError } from '../../../utils/key-quota';
import { revokeTokenFamily, revokeAllUserTokens } from '../../../services/token.service';
import { ensureBlockingSchema } from '../../../services/block.service';
import { ensureSessionPolicySchema, expireStaleSessions } from '../../../services/session-policy.service';

const router = Router();

const blockSchema = z.object({
  reason: z.string().trim().max(250).optional(),
  scope: z.enum(['global', 'tenant']).optional(),
});

async function requirePlatformOwner(req: Request, res: Response, next: NextFunction) {
  const userId = req.user?.sub;
  if (!userId) return res.status(401).json({ error: 'Unauthorized' });
  try {
    const quota = await getUserKeyQuota(userId);
    if (!quota.unlimited) {
      return res.status(403).json({ error: 'Platform owner access required' });
    }
    next();
  } catch (err) {
    logger.error({ err }, 'Platform owner verification failed');
    res.status(500).json({ error: 'Internal server error' });
  }
}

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
  row.fill = { type: 'pattern', pattern: 'solid', fgColor: { argb: 'FF123B36' } };
  row.alignment = { vertical: 'middle', horizontal: 'left' };
  row.height = 24;
  sheet.views = [{ state: 'frozen', ySplit: 1 }];
  if (sheet.columnCount > 0) {
    sheet.autoFilter = { from: { row: 1, column: 1 }, to: { row: 1, column: sheet.columnCount } };
  }
}

router.use(authMiddleware, requirePlatformOwner);

// GET /admin/overview - Platform-wide stats for Amygdala's own users (client_id IS NULL)
router.get('/overview', async (_req, res) => {
  try {
    await ensureBlockingSchema();
    await ensureSessionPolicySchema();
    await expireStaleSessions(null);

    const totalUsers = parseInt((await query('SELECT COUNT(*) FROM users WHERE client_id IS NULL')).rows[0].count, 10);
    const blockedUsers = parseInt((await query('SELECT COUNT(*) FROM users WHERE client_id IS NULL AND COALESCE(is_blocked, false) = true')).rows[0].count, 10);
    const activeSessions = parseInt((await query("SELECT COUNT(*) FROM tenant_login_sessions WHERE client_id IS NULL AND status = 'active'")).rows[0].count, 10);
    const loginsToday = parseInt((await query('SELECT COUNT(*) FROM tenant_login_sessions WHERE client_id IS NULL AND logged_in_at >= CURRENT_DATE')).rows[0].count, 10);

    let totalPastUsers = 0;
    try {
      totalPastUsers = parseInt((await query('SELECT COUNT(*) FROM past_users WHERE client_id IS NULL')).rows[0].count, 10);
    } catch (err: any) {
      if (err?.code !== '42P01') throw err;
    }

    res.json({ totalUsers, blockedUsers, activeSessions, loginsToday, totalPastUsers });
  } catch (err) {
    logger.error({ err }, 'Error loading platform admin overview');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /admin/users - List all users registered directly on Amygdala (client_id IS NULL)
router.get('/users', async (_req, res) => {
  try {
    await ensureBlockingSchema();
    const result = await query(
      `SELECT u.id,
              u.email,
              COALESCE(NULLIF(TRIM(u.name), ''), (
                SELECT NULLIF(TRIM(s.user_name), '')
                FROM tenant_login_sessions s
                WHERE s.user_id = u.id AND s.client_id IS NULL AND s.user_name IS NOT NULL AND TRIM(s.user_name) <> ''
                ORDER BY s.logged_in_at DESC
                LIMIT 1
              )) AS name,
              u.email_verified,
              (u.mfa_secret IS NOT NULL) AS mfa_enabled,
              COALESCE(u.is_blocked, false) AS is_blocked,
              u.blocked_at,
              u.blocked_reason,
              u.created_at,
              ARRAY(SELECT DISTINCT oi.provider FROM oauth_identities oi WHERE oi.user_id = u.id ORDER BY oi.provider) AS oauth_providers,
              (SELECT MAX(s.logged_in_at) FROM tenant_login_sessions s WHERE s.user_id = u.id AND s.client_id IS NULL) AS last_login_at,
              (SELECT COUNT(*)::int FROM api_clients c WHERE c.user_id = u.id) AS project_count
       FROM users u
       WHERE u.client_id IS NULL
       ORDER BY u.created_at DESC`
    );
    res.json({ users: result.rows });
  } catch (err) {
    logger.error({ err }, 'Error listing platform users');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /admin/sessions - List login sessions for Amygdala itself (client_id IS NULL)
router.get('/sessions', async (_req, res) => {
  try {
    await ensureBlockingSchema();
    await ensureSessionPolicySchema();
    await expireStaleSessions(null);

    const result = await query(
      `SELECT s.id,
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
              ARRAY(SELECT DISTINCT oi.provider FROM oauth_identities oi WHERE oi.user_id = s.user_id ORDER BY oi.provider) AS oauth_providers
       FROM tenant_login_sessions s
       LEFT JOIN users u ON u.id = s.user_id
       WHERE s.client_id IS NULL
       ORDER BY s.logged_in_at DESC
       LIMIT 200`
    );
    res.json({ sessions: result.rows });
  } catch (err) {
    logger.error({ err }, 'Error listing platform sessions');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /admin/sessions/:sessionId - Revoke an Amygdala platform user session
router.delete('/sessions/:sessionId', async (req, res) => {
  const sessionId = req.params.sessionId;
  if (!UUID_REGEX.test(sessionId)) return res.status(400).json({ error: 'Invalid session ID format' });

  try {
    const sessRes = await query(
      'SELECT id, user_id, family_id FROM tenant_login_sessions WHERE id = $1 AND client_id IS NULL',
      [sessionId]
    );
    if (sessRes.rows.length === 0) return res.status(404).json({ error: 'Session not found' });
    const session = sessRes.rows[0];

    await query("UPDATE tenant_login_sessions SET status = 'revoked', revoke_reason = 'manual_revoked', last_active_at = now() WHERE id = $1", [sessionId])
      .catch(() => query("UPDATE tenant_login_sessions SET status = 'revoked', last_active_at = now() WHERE id = $1", [sessionId]));
    if (session.family_id) {
      await revokeTokenFamily(session.family_id);
    } else {
      await revokeAllUserTokens(session.user_id);
    }

    logger.info({ ownerId: req.user?.sub, sessionId, targetUserId: session.user_id }, 'Platform session revoked by owner');
    res.json({ message: 'Platform session revoked and active tokens invalidated.' });
  } catch (err) {
    logger.error({ err }, 'Error revoking platform session');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /admin/users/:targetUserId/block - Block an Amygdala platform user (globally by default)
router.post('/users/:targetUserId/block', validate(blockSchema), async (req, res) => {
  const targetUserId = req.params.targetUserId;
  const ownerId = req.user?.sub;
  if (!UUID_REGEX.test(targetUserId)) return res.status(400).json({ error: 'Invalid user ID format' });
  if (targetUserId === ownerId) {
    return res.status(400).json({ error: 'You cannot block your own owner account.' });
  }

  try {
    await ensureBlockingSchema();
    const targetRes = await query('SELECT id, email FROM users WHERE id = $1 AND client_id IS NULL', [targetUserId]);
    if (targetRes.rows.length === 0) return res.status(404).json({ error: 'Platform user not found' });
    const target = targetRes.rows[0];

    const reason = typeof req.body?.reason === 'string' && req.body.reason.trim()
      ? req.body.reason.trim()
      : 'Blocked by Amygdala platform owner';
    const scope: 'global' | 'tenant' = req.body?.scope === 'tenant' ? 'tenant' : 'global';

    await query(
      `UPDATE users
       SET is_blocked = true, blocked_at = now(), blocked_reason = $1, tokens_revoked_at = now(), updated_at = now()
       WHERE id = $2`,
      [reason, targetUserId]
    );
    await query(
      `INSERT INTO blocked_emails (email, client_id, scope, reason, blocked_by, blocked_at)
       VALUES ($1, NULL, $2, $3, $4, now())
       ON CONFLICT (LOWER(email), COALESCE(client_id, '00000000-0000-0000-0000-000000000000'), scope)
       DO UPDATE SET reason = EXCLUDED.reason, blocked_by = EXCLUDED.blocked_by, blocked_at = now()`,
      [target.email, scope, reason, ownerId]
    );
    await query("UPDATE tenant_login_sessions SET status = 'revoked' WHERE user_id = $1", [targetUserId]);
    await revokeAllUserTokens(targetUserId);

    if (scope === 'global') {
      const tenantUsers = await query(
        'SELECT id FROM users WHERE LOWER(email) = LOWER($1) AND id <> $2',
        [target.email, ownerId]
      );
      for (const tu of tenantUsers.rows) {
        await query(
          `UPDATE users
           SET is_blocked = true, blocked_at = now(), blocked_reason = $1, tokens_revoked_at = now(), updated_at = now()
           WHERE id = $2`,
          [reason, tu.id]
        );
        await query("UPDATE tenant_login_sessions SET status = 'revoked' WHERE user_id = $1", [tu.id]);
        await revokeAllUserTokens(tu.id);
      }
    }

    logger.info({ ownerId, targetUserId, scope }, 'Platform user blocked by owner');
    res.json({ message: 'Platform user blocked by Amygdala and all sessions revoked.', blocked: true, scope });
  } catch (err) {
    logger.error({ err }, 'Error blocking platform user');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /admin/users/:targetUserId/unblock - Unblock an Amygdala platform user
router.post('/users/:targetUserId/unblock', async (req, res) => {
  const targetUserId = req.params.targetUserId;
  if (!UUID_REGEX.test(targetUserId)) return res.status(400).json({ error: 'Invalid user ID format' });

  try {
    await ensureBlockingSchema();
    const targetRes = await query('SELECT id, email FROM users WHERE id = $1 AND client_id IS NULL', [targetUserId]);
    if (targetRes.rows.length === 0) return res.status(404).json({ error: 'Platform user not found' });
    const target = targetRes.rows[0];

    await query(
      `UPDATE users
       SET is_blocked = false, blocked_at = NULL, blocked_reason = NULL, tokens_revoked_at = NULL, updated_at = now()
       WHERE LOWER(email) = LOWER($1)`,
      [target.email]
    );
    await query(
      `DELETE FROM blocked_emails
       WHERE LOWER(email) = LOWER($1) AND (client_id IS NULL OR scope = 'global')`,
      [target.email]
    );

    logger.info({ ownerId: req.user?.sub, targetUserId }, 'Platform user unblocked by owner');
    res.json({ message: 'Platform user unblocked successfully.', blocked: false });
  } catch (err) {
    logger.error({ err }, 'Error unblocking platform user');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /admin/users/:targetUserId/disable-mfa - Disable/reset TOTP MFA for a platform user
router.post('/users/:targetUserId/disable-mfa', async (req, res) => {
  const targetUserId = req.params.targetUserId;
  if (!UUID_REGEX.test(targetUserId)) return res.status(400).json({ error: 'Invalid user ID format' });
  try {
    const updated = await query(
      `UPDATE users
       SET mfa_secret = NULL,
           mfa_pending_secret = NULL,
           mfa_last_verified_step = NULL,
           mfa_enabled_at = NULL,
           updated_at = now()
       WHERE id = $1 AND client_id IS NULL
       RETURNING id`,
      [targetUserId]
    );
    if (updated.rows.length === 0) return res.status(404).json({ error: 'Platform user not found' });
    await query('DELETE FROM mfa_recovery_codes WHERE user_id = $1', [targetUserId]).catch(() => {});
    await recordAuditEvent({
      req,
      eventType: 'admin.user_mfa_disabled',
      actorUserId: req.user?.sub ?? null,
      targetUserId,
      clientId: null,
      outcome: 'success',
    });
    logger.info({ ownerId: req.user?.sub, targetUserId }, 'Platform user TOTP MFA disabled by owner');
    res.json({ message: 'Authenticator (TOTP) MFA disabled for this user.', mfaEnabled: false });
  } catch (err) {
    logger.error({ err }, 'Error disabling platform user MFA');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /admin/users/:targetUserId - Archive platform user into past_users and remove active credentials
router.delete('/users/:targetUserId', async (req, res) => {
  const targetUserId = req.params.targetUserId;
  const ownerId = req.user?.sub;
  if (!UUID_REGEX.test(targetUserId)) return res.status(400).json({ error: 'Invalid user ID format' });
  if (targetUserId === ownerId) {
    return res.status(400).json({ error: 'You cannot archive your own owner account from Admin.' });
  }

  try {
    const userRes = await query(
      'SELECT id, email, name, email_verified, (mfa_secret IS NOT NULL) AS had_mfa, created_at FROM users WHERE id = $1 AND client_id IS NULL',
      [targetUserId]
    );
    if (userRes.rows.length === 0) return res.status(404).json({ error: 'Platform user not found' });
    const user = userRes.rows[0];

    const oauthRes = await query('SELECT DISTINCT provider FROM oauth_identities WHERE user_id = $1', [targetUserId]);
    const providers = oauthRes.rows.map((r: any) => String(r.provider));

    // Atomically archive platform user, revoke sessions, and delete active user record
    await withTransaction(async (client) => {
      await client.query(
        `INSERT INTO past_users (
           original_user_id, client_id, email, name, email_verified, had_mfa,
           oauth_providers, original_created_at, deletion_reason, deleted_from_origin
         )
         VALUES ($1, NULL, $2, $3, $4, $5, $6, $7, 'admin_removed', 'amygdala-admin')`,
        [user.id, user.email, user.name || null, !!user.email_verified, !!user.had_mfa, providers, user.created_at || null]
      );
      await client.query('UPDATE refresh_tokens SET revoked = true WHERE user_id = $1', [targetUserId]);
      await client.query('UPDATE users SET tokens_revoked_at = now() WHERE id = $1', [targetUserId]);
      await client.query('DELETE FROM users WHERE id = $1 AND client_id IS NULL', [targetUserId]);
    });
    await revokeAllUserTokens(targetUserId).catch(() => {});

    logger.info({ ownerId, targetUserId }, 'Platform user archived to past_users by owner');
    res.json({ message: 'User moved to Past Users archive and active sessions revoked.' });
  } catch (err) {
    logger.error({ err }, 'Error archiving platform user');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /admin/past-users - Archived Amygdala platform users
router.get('/past-users', async (_req, res) => {
  try {
    const result = await query(
      `SELECT id, original_user_id, email, name, email_verified, had_mfa, oauth_providers,
              original_created_at, deleted_at, deletion_reason, deleted_from_origin
       FROM past_users
       WHERE client_id IS NULL
       ORDER BY deleted_at DESC
       LIMIT 200`
    );
    res.json({ pastUsers: result.rows });
  } catch (err: any) {
    if (err?.code === '42P01') return res.json({ pastUsers: [] });
    logger.error({ err }, 'Error listing platform past users');
    res.status(500).json({ error: 'Internal server error' });
  }
});

// GET /admin/export.xlsx - Export all Amygdala platform users, sessions, past users & blocked emails
router.get('/export.xlsx', async (_req, res) => {
  try {
    await ensureBlockingSchema();
    await ensureSessionPolicySchema();
    await expireStaleSessions(null);

    const usersRows = (await query(
      `SELECT u.id, u.email, u.name, u.email_verified, (u.mfa_secret IS NOT NULL) AS mfa_enabled,
              COALESCE(u.is_blocked, false) AS is_blocked, u.blocked_at, u.blocked_reason, u.created_at,
              ARRAY(SELECT DISTINCT oi.provider FROM oauth_identities oi WHERE oi.user_id = u.id ORDER BY oi.provider) AS oauth_providers,
              (SELECT COUNT(*)::int FROM api_clients c WHERE c.user_id = u.id) AS project_count
       FROM users u
       WHERE u.client_id IS NULL
       ORDER BY u.created_at DESC`
    )).rows;

    const sessionRows = (await query(
      `SELECT s.id, s.user_email, COALESCE(NULLIF(TRIM(s.user_name), ''), u.name) AS user_name,
              s.ip_address, s.device_info, s.logged_in_at, s.expires_at, s.status,
              COALESCE(u.is_blocked, false) AS user_is_blocked
       FROM tenant_login_sessions s
       LEFT JOIN users u ON u.id = s.user_id
       WHERE s.client_id IS NULL
       ORDER BY s.logged_in_at DESC`
    )).rows;

    let pastRows: any[] = [];
    try {
      pastRows = (await query('SELECT * FROM past_users WHERE client_id IS NULL ORDER BY deleted_at DESC')).rows;
    } catch (err: any) {
      if (err?.code !== '42P01') throw err;
    }

    let blockedRows: any[] = [];
    try {
      blockedRows = (await query("SELECT email, scope, reason, blocked_at FROM blocked_emails WHERE client_id IS NULL OR scope = 'global' ORDER BY blocked_at DESC")).rows;
    } catch (err: any) {
      if (err?.code !== '42P01' && !isMissingColumnError(err)) throw err;
    }

    const wb = new ExcelJS.Workbook();
    wb.creator = 'Amygdala Admin';
    wb.created = new Date();

    const sUsers = wb.addWorksheet('Amygdala Users');
    sUsers.columns = [
      { header: 'Name', key: 'name', width: 24 },
      { header: 'Email', key: 'email', width: 32 },
      { header: 'Providers', key: 'providers', width: 18 },
      { header: 'Projects Owned', key: 'projects', width: 15 },
      { header: 'Status', key: 'status', width: 12 },
      { header: 'Blocked Reason', key: 'reason', width: 28 },
      { header: 'MFA Enabled', key: 'mfa', width: 13 },
      { header: 'Joined At', key: 'joined', width: 22 },
      { header: 'User ID', key: 'id', width: 38 },
    ];
    usersRows.forEach((u: any) => sUsers.addRow({
      name: u.name || '',
      email: u.email,
      providers: Array.isArray(u.oauth_providers) && u.oauth_providers.length ? u.oauth_providers.join(', ') : 'email/password',
      projects: u.project_count ?? 0,
      status: u.is_blocked ? 'Blocked' : 'Active',
      reason: u.blocked_reason || '',
      mfa: u.mfa_enabled ? 'Yes' : 'No',
      joined: formatIso(u.created_at),
      id: u.id,
    }));
    styleExcelHeader(sUsers);

    const sSess = wb.addWorksheet('Platform Sessions');
    sSess.columns = [
      { header: 'Name', key: 'name', width: 24 },
      { header: 'Email', key: 'email', width: 32 },
      { header: 'Status', key: 'status', width: 12 },
      { header: 'Blocked', key: 'blocked', width: 10 },
      { header: 'IP Address', key: 'ip', width: 18 },
      { header: 'Device', key: 'device', width: 46 },
      { header: 'Logged In At', key: 'loggedIn', width: 22 },
      { header: 'Expires At', key: 'expires', width: 22 },
      { header: 'Session ID', key: 'id', width: 38 },
    ];
    sessionRows.forEach((s: any) => sSess.addRow({
      name: s.user_name || '',
      email: s.user_email,
      status: s.status,
      blocked: s.user_is_blocked ? 'Yes' : 'No',
      ip: s.ip_address || '',
      device: s.device_info || '',
      loggedIn: formatIso(s.logged_in_at),
      expires: formatIso(s.expires_at),
      id: s.id,
    }));
    styleExcelHeader(sSess);

    const sPast = wb.addWorksheet('Past Users');
    sPast.columns = [
      { header: 'Name', key: 'name', width: 24 },
      { header: 'Retained Email', key: 'email', width: 32 },
      { header: 'Reason', key: 'reason', width: 24 },
      { header: 'Deleted At', key: 'deleted', width: 22 },
    ];
    pastRows.forEach((u: any) => sPast.addRow({ name: u.name || '', email: u.email, reason: u.deletion_reason || '', deleted: formatIso(u.deleted_at) }));
    styleExcelHeader(sPast);

    const sBlk = wb.addWorksheet('Blocked Emails');
    sBlk.columns = [
      { header: 'Email', key: 'email', width: 32 },
      { header: 'Scope', key: 'scope', width: 12 },
      { header: 'Reason', key: 'reason', width: 36 },
      { header: 'Blocked At', key: 'at', width: 22 },
    ];
    blockedRows.forEach((b: any) => sBlk.addRow({ email: b.email, scope: b.scope, reason: b.reason || '', at: formatIso(b.blocked_at) }));
    styleExcelHeader(sBlk);

    const buf = await wb.xlsx.writeBuffer();
    const datePart = new Date().toISOString().slice(0, 10);
    res.setHeader('Content-Type', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet');
    res.setHeader('Content-Disposition', `attachment; filename="amygdala-platform-admin-${datePart}.xlsx"`);
    res.send(Buffer.from(buf));
  } catch (err) {
    logger.error({ err }, 'Error exporting platform admin workbook');
    res.status(500).json({ error: 'Failed to export platform data' });
  }
});

export default router;
