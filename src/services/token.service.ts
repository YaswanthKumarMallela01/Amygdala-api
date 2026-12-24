import { query, withTransaction } from '../db/client';
import { generateRandomToken, hashToken } from '../utils/crypto';
import { logger } from '../utils/logger';
import { markSessionRevoked, markUserTokensRevoked } from './redis.service';
import crypto from 'crypto';

export async function createRefreshToken(
  userId: string,
  deviceInfo?: string,
  ttlMinutes: number = 2880
): Promise<{ rawToken: string; familyId: string; expiresAt: Date }> {
  const rawToken = generateRandomToken();
  const tokenHash = hashToken(rawToken);
  const familyId = crypto.randomUUID();
  const safeMinutes = Math.max(1, Math.min(525600, Math.round(ttlMinutes || 2880)));
  const expiresAt = new Date(Date.now() + safeMinutes * 60_000);

  await query(
    `INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at, device_info)
     VALUES ($1, $2, $3, $4, $5)`,
    [userId, tokenHash, familyId, expiresAt, deviceInfo || null]
  );

  return { rawToken, familyId, expiresAt };
}

/**
 * Atomic, transactional refresh token rotation with row-level locking (SELECT ... FOR UPDATE)
 * and reuse/theft detection across the token family.
 */
export async function rotateRefreshToken(
  rawToken: string
): Promise<{ rawToken: string; userId: string; familyId: string; expiresAt: Date }> {
  const tokenHash = hashToken(rawToken);

  const outcome = await withTransaction(async (client) => {
    const result = await client.query(
      'SELECT * FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE',
      [tokenHash]
    );

    if (result.rows.length === 0) {
      return { status: 'invalid' as const };
    }

    const tokenRecord = result.rows[0];

    if (tokenRecord.revoked) {
      // Reuse detection: revoke the entire family atomically
      await client.query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [tokenRecord.family_id]);
      return { status: 'reuse' as const, familyId: tokenRecord.family_id as string };
    }

    const absoluteExpiresAt = new Date(tokenRecord.expires_at);
    if (Date.now() >= absoluteExpiresAt.getTime()) {
      await client.query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [tokenRecord.family_id]);
      return { status: 'expired' as const, familyId: tokenRecord.family_id as string };
    }

    // Conditionally consume the token inside the transaction
    const consumed = await client.query(
      'UPDATE refresh_tokens SET revoked = true WHERE id = $1 AND revoked = false RETURNING id',
      [tokenRecord.id]
    );
    if (consumed.rows.length === 0) {
      await client.query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [tokenRecord.family_id]);
      return { status: 'reuse' as const, familyId: tokenRecord.family_id as string };
    }

    // Create replacement token in the same family, keeping the session's absolute expires_at
    const newRawToken = generateRandomToken();
    const newTokenHash = hashToken(newRawToken);
    await client.query(
      `INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at, device_info)
       VALUES ($1, $2, $3, $4, $5)`,
      [tokenRecord.user_id, newTokenHash, tokenRecord.family_id, absoluteExpiresAt, tokenRecord.device_info]
    );

    return {
      status: 'ok' as const,
      rawToken: newRawToken,
      userId: tokenRecord.user_id as string,
      familyId: tokenRecord.family_id as string,
      expiresAt: absoluteExpiresAt,
    };
  });

  if (outcome.status === 'invalid') {
    throw new Error('Invalid refresh token');
  }
  if (outcome.status === 'reuse') {
    logger.warn({ familyId: outcome.familyId }, 'Refresh token reuse detected');
    await markSessionRevoked(outcome.familyId);
    throw new Error('Token reuse detected');
  }
  if (outcome.status === 'expired') {
    await markSessionRevoked(outcome.familyId);
    throw new Error('Refresh token expired');
  }

  return {
    rawToken: outcome.rawToken,
    userId: outcome.userId,
    familyId: outcome.familyId,
    expiresAt: outcome.expiresAt,
  };
}

export async function revokeRefreshToken(rawToken: string): Promise<string | null> {
  const tokenHash = hashToken(rawToken);
  const familyId = await withTransaction(async (client) => {
    const result = await client.query(
      'UPDATE refresh_tokens SET revoked = true WHERE token_hash = $1 RETURNING family_id',
      [tokenHash]
    );
    const fam = (result.rows[0]?.family_id as string) || null;
    if (fam) {
      await client.query('UPDATE refresh_tokens SET revoked = true WHERE family_id = $1', [fam]);
    }
    return fam;
  });
  if (familyId) {
    await markSessionRevoked(familyId);
  }
  return familyId;
}

export async function revokeTokenFamily(familyId: string): Promise<void> {
  await query(
    'UPDATE refresh_tokens SET revoked = true WHERE family_id = $1',
    [familyId]
  );
  await markSessionRevoked(familyId);
}

export async function revokeAllUserTokens(userId: string): Promise<void> {
  const revokedAt = new Date();
  await withTransaction(async (client) => {
    await client.query('UPDATE refresh_tokens SET revoked = true WHERE user_id = $1', [userId]);
    await client.query('UPDATE users SET tokens_revoked_at = $1 WHERE id = $2', [revokedAt, userId]);
  });
  await markUserTokensRevoked(userId, revokedAt.getTime());
}
