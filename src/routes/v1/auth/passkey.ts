import { Router } from 'express';
import { z } from 'zod';
import { authMiddleware } from '../../../middleware/auth';
import { validate } from '../../../middleware/validate';
import { query } from '../../../db/client';
import {
  createRegistrationChallengeOptions,
  verifyAndSaveRegistration,
  createAuthenticationChallengeOptions,
  verifyPasskeyAuthentication,
  createPasskeyHandoffCode,
  consumePasskeyHandoffCode,
} from '../../../services/passkey.service';
import { signAccessToken } from '../../../services/jwt.service';
import { createRefreshToken } from '../../../services/token.service';
import { getUserOrEmailBlockStatus, sendBlockedResponse } from '../../../services/block.service';
import { getClientSessionTtlMinutes, createTenantLoginSession } from '../../../services/session-policy.service';
import { recordAuditEvent } from '../../../services/audit.service';
import { setRefreshCookie } from '../../../utils/cookies';
import { logger } from '../../../utils/logger';

const router = Router();
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

// GET /v1/auth/passkey - list current user's passkeys for this project
router.get('/', authMiddleware, async (req, res) => {
  try {
    const clientId = req.apiClient?.id ?? null;
    const rowsRes = clientId
      ? await query(
          `SELECT id, credential_id, device_type, backed_up, friendly_name, created_at, last_used_at
           FROM webauthn_credentials
           WHERE user_id = $1 AND client_id = $2
           ORDER BY created_at DESC`,
          [req.user!.sub, clientId]
        )
      : await query(
          `SELECT id, credential_id, device_type, backed_up, friendly_name, created_at, last_used_at
           FROM webauthn_credentials
           WHERE user_id = $1 AND client_id IS NULL
           ORDER BY created_at DESC`,
          [req.user!.sub]
        );
    return res.json({ passkeys: rowsRes.rows });
  } catch (err) {
    logger.error({ err }, 'Passkey list error');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /v1/auth/passkey/:id
router.delete('/:id', authMiddleware, async (req, res) => {
  if (!UUID_RE.test(req.params.id)) return res.status(400).json({ error: 'Invalid passkey ID' });
  try {
    const clientId = req.apiClient?.id ?? null;
    const deleted = clientId
      ? await query(
          'DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2 AND client_id = $3 RETURNING id',
          [req.params.id, req.user!.sub, clientId]
        )
      : await query(
          'DELETE FROM webauthn_credentials WHERE id = $1 AND user_id = $2 AND client_id IS NULL RETURNING id',
          [req.params.id, req.user!.sub]
        );
    if (deleted.rows.length === 0) return res.status(404).json({ error: 'Passkey not found' });
    await recordAuditEvent({
      req,
      eventType: 'passkey.deleted',
      actorUserId: req.user!.sub,
      targetUserId: req.user!.sub,
      clientId,
      outcome: 'success',
      metadata: { passkeyId: req.params.id },
    });
    return res.json({ message: 'Passkey removed' });
  } catch (err) {
    logger.error({ err }, 'Passkey delete error');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

// POST /v1/auth/passkey/register/options
router.post('/register/options', authMiddleware, async (req, res) => {
  try {
    const result = await createRegistrationChallengeOptions({
      userId: req.user!.sub,
      userEmail: req.user!.email,
      userName: req.user!.name || null,
      clientId: req.apiClient?.id ?? null,
      projectName: req.apiClient?.name,
    });
    return res.json(result);
  } catch (err) {
    logger.error({ err }, 'Passkey register options error');
    return res.status(500).json({ error: 'Could not start passkey registration' });
  }
});

const registerVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.any(),
  friendlyName: z.string().max(80).optional(),
});

// POST /v1/auth/passkey/register/verify
router.post('/register/verify', authMiddleware, validate(registerVerifySchema), async (req, res) => {
  try {
    const clientId = req.apiClient?.id ?? null;
    const result = await verifyAndSaveRegistration({
      challengeId: req.body.challengeId,
      userId: req.user!.sub,
      clientId,
      response: req.body.response,
      friendlyName: req.body.friendlyName,
    });
    if (!result.ok) {
      await recordAuditEvent({
        req,
        eventType: 'passkey.register_failed',
        actorUserId: req.user!.sub,
        targetUserId: req.user!.sub,
        clientId,
        outcome: 'failure',
        metadata: { code: result.code },
      });
      return res.status(result.status).json({ error: result.error, code: result.code });
    }
    await recordAuditEvent({
      req,
      eventType: 'passkey.registered',
      actorUserId: req.user!.sub,
      targetUserId: req.user!.sub,
      clientId,
      outcome: 'success',
      metadata: { passkeyId: result.credential.id },
    });
    return res.status(201).json({ credential: result.credential });
  } catch (err) {
    logger.error({ err }, 'Passkey register verify error');
    return res.status(400).json({ error: 'Passkey registration verification failed', code: 'PASSKEY_VERIFY_FAILED' });
  }
});

const loginOptionsSchema = z.object({
  email: z.string().email().optional(),
});

// POST /v1/auth/passkey/login/options
router.post('/login/options', validate(loginOptionsSchema), async (req, res) => {
  try {
    const result = await createAuthenticationChallengeOptions({
      clientId: req.apiClient?.id ?? null,
      email: req.body?.email,
    });
    return res.json(result);
  } catch (err) {
    logger.error({ err }, 'Passkey login options error');
    return res.status(500).json({ error: 'Could not start passkey sign-in' });
  }
});

const loginVerifySchema = z.object({
  challengeId: z.string().uuid(),
  response: z.any(),
  handoff: z.boolean().optional(),
});

// POST /v1/auth/passkey/login/verify
router.post('/login/verify', validate(loginVerifySchema), async (req, res) => {
  try {
    const clientId = req.apiClient?.id ?? null;
    const result = await verifyPasskeyAuthentication({
      challengeId: req.body.challengeId,
      clientId,
      response: req.body.response,
    });
    if (!result.ok) {
      await recordAuditEvent({
        req,
        eventType: 'passkey.login_failed',
        clientId,
        outcome: 'failure',
        metadata: { code: result.code },
      });
      return res.status(result.status).json({ error: result.error, code: result.code });
    }

    const blockStatus = await getUserOrEmailBlockStatus({
      userId: result.user.id,
      email: result.user.email,
      clientId,
    });
    if (blockStatus.blocked) {
      await recordAuditEvent({
        req,
        eventType: 'passkey.login_blocked',
        actorUserId: result.user.id,
        targetUserId: result.user.id,
        clientId,
        outcome: 'blocked',
      });
      return sendBlockedResponse(res, blockStatus.reason);
    }

    await recordAuditEvent({
      req,
      eventType: 'passkey.login_succeeded',
      actorUserId: result.user.id,
      targetUserId: result.user.id,
      clientId,
      outcome: 'success',
    });

    if (req.body.handoff) {
      const handoff = await createPasskeyHandoffCode(result.user.id, clientId);
      return res.json({ code: handoff.code, expiresAt: handoff.expiresAt });
    }

    const deviceInfo = req.header('user-agent');
    const ttlMinutes = await getClientSessionTtlMinutes(clientId);
    const { rawToken, familyId, expiresAt } = await createRefreshToken(result.user.id, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: result.user.id, email: result.user.email, name: result.user.name || undefined, mfa_verified: true, sid: familyId, clientId },
      ttlMinutes * 60
    );
    await createTenantLoginSession({
      clientId,
      userId: result.user.id,
      userEmail: result.user.email,
      userName: result.user.name,
      ipAddress: req.ip || null,
      deviceInfo: deviceInfo || null,
      familyId,
      ttlMinutes,
    });
    setRefreshCookie(req, res, rawToken);
    return res.json({
      accessToken,
      refreshToken: rawToken,
      expiresAt: expiresAt.toISOString(),
      user: result.user,
    });
  } catch (err) {
    logger.error({ err }, 'Passkey login verify error');
    return res.status(401).json({ error: 'Passkey verification failed', code: 'PASSKEY_VERIFY_FAILED' });
  }
});

const exchangeSchema = z.object({
  code: z.string().min(20),
});

// POST /v1/auth/passkey/exchange - exchanges single-use hosted passkey handoff code for tenant-bound tokens
router.post('/exchange', validate(exchangeSchema), async (req, res) => {
  try {
    const clientId = req.apiClient?.id ?? null;
    const row = await consumePasskeyHandoffCode(req.body.code, clientId);
    if (!row) {
      return res.status(401).json({ error: 'Passkey handoff code is invalid, expired, or already used.', code: 'PASSKEY_CODE_INVALID' });
    }

    const uRes = await query('SELECT id, email, name FROM users WHERE id = $1', [row.user_id]);
    if (uRes.rows.length === 0) return res.status(401).json({ error: 'User not found' });
    const user = uRes.rows[0];

    const blockStatus = await getUserOrEmailBlockStatus({ userId: user.id, email: user.email, clientId });
    if (blockStatus.blocked) return sendBlockedResponse(res, blockStatus.reason);

    const deviceInfo = req.header('user-agent');
    const ttlMinutes = await getClientSessionTtlMinutes(clientId);
    const { rawToken, familyId, expiresAt } = await createRefreshToken(user.id, deviceInfo, ttlMinutes);
    const accessToken = signAccessToken(
      { sub: user.id, email: user.email, name: user.name || undefined, mfa_verified: true, sid: familyId, clientId },
      ttlMinutes * 60
    );
    await createTenantLoginSession({
      clientId,
      userId: user.id,
      userEmail: user.email,
      userName: user.name || null,
      ipAddress: req.ip || null,
      deviceInfo: deviceInfo || null,
      familyId,
      ttlMinutes,
    });
    setRefreshCookie(req, res, rawToken);
    return res.json({
      accessToken,
      refreshToken: rawToken,
      expiresAt: expiresAt.toISOString(),
      user: { id: user.id, email: user.email, name: user.name || null },
    });
  } catch (err) {
    logger.error({ err }, 'Passkey code exchange error');
    return res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
