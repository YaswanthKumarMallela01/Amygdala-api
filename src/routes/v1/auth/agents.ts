import { Router } from 'express';
import { authMiddleware } from '../../../middleware/auth';
import { query } from '../../../db/client';
import { revokeGrantCascade } from '../../../services/oauth21.service';
import { recordAuditEvent } from '../../../services/audit.service';
import { logger } from '../../../utils/logger';

const router = Router();
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// GET /v1/auth/agents/grants - list all AI agent / MCP grants authorized by this user
router.get('/grants', authMiddleware, async (req, res) => {
  try {
    const result = await query(
      `SELECT id, client_id, client_name, resource, scopes, created_at, last_used_at, revoked_at,
              (revoked_at IS NULL) AS active
       FROM oauth_agent_grants
       WHERE user_id = $1
       ORDER BY created_at DESC`,
      [req.user!.sub]
    );
    return res.json({ grants: result.rows });
  } catch (err) {
    logger.error({ err }, 'Error listing agent grants');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /v1/auth/agents/grants/:grantId - revoke an agent grant and cascade to all issued tokens
router.delete('/grants/:grantId', authMiddleware, async (req, res) => {
  const { grantId } = req.params;
  if (!UUID_RE.test(grantId)) {
    return res.status(400).json({ error: 'Invalid grant ID format' });
  }
  try {
    const revoked = await revokeGrantCascade(grantId, req.user!.sub);
    if (!revoked) {
      return res.status(404).json({ error: 'Agent grant not found' });
    }
    await recordAuditEvent({
      req,
      eventType: 'oauth.grant_revoked',
      actorUserId: req.user!.sub,
      targetUserId: req.user!.sub,
      clientId: req.apiClient?.id ?? null,
      outcome: 'success',
      metadata: { grantId, via: 'user_dashboard' },
    });
    return res.json({ message: 'Agent grant revoked successfully', grantId, active: false });
  } catch (err) {
    logger.error({ err }, 'Error revoking agent grant');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
