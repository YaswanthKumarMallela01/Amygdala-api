import { query } from '../db/client';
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

export async function rotateRefreshToken(
  rawToken: string
): Promise<{ rawToken: string; userId: string; familyId: string; expiresAt: Date }> {
  const tokenHash = hashToken(rawToken);

  const result = await query(
    `SELECT * FROM refresh_tokens WHERE token_hash = $1`,
    [tokenHash]
  );

  if (result.rows.length === 0) {
    throw new Error('Invalid refresh token');
  }

  const tokenRecord = result.rows[0];

  if (tokenRecord.revoked) {
    // Reuse detection
    logger.warn({ familyId: tokenRecord.family_id }, 'Refresh token reuse detected');
    await query(
      `UPDATE refresh_tokens SET revoked = true WHERE family_id = $1`,
      [tokenRecord.family_id]
    );
    await markSessionRevoked(tokenRecord.family_id);
    throw new Error('Token reuse detected');
  }

  const absoluteExpiresAt = new Date(tokenRecord.expires_at);
  if (new Date() >= absoluteExpiresAt) {
    await query(`UPDATE refresh_tokens SET revoked = true WHERE family_id = $1`, [tokenRecord.family_id]);
    await markSessionRevoked(tokenRecord.family_id);
    throw new Error('Refresh token expired');
  }

  // Revoke old token
  await query(
    `UPDATE refresh_tokens SET revoked = true WHERE id = $1`,
    [tokenRecord.id]
  );

  // Create new token in same family, keeping the session's absolute expires_at
  // so configurable project session expiry always forces re-authentication.
  const newRawToken = generateRandomToken();
  const newTokenHash = hashToken(newRawToken);

  await query(
    `INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at, device_info)
     VALUES ($1, $2, $3, $4, $5)`,
    [tokenRecord.user_id, newTokenHash, tokenRecord.family_id, absoluteExpiresAt, tokenRecord.device_info]
  );

  return { rawToken: newRawToken, userId: tokenRecord.user_id, familyId: tokenRecord.family_id, expiresAt: absoluteExpiresAt };
}

export async function revokeRefreshToken(rawToken: string): Promise<string | null> {
  const tokenHash = hashToken(rawToken);
  const result = await query(
    `UPDATE refresh_tokens SET revoked = true WHERE token_hash = $1 RETURNING family_id`,
    [tokenHash]
  );
  const familyId = result.rows[0]?.family_id || null;
  if (familyId) {
    await query(`UPDATE refresh_tokens SET revoked = true WHERE family_id = $1`, [familyId]);
    await markSessionRevoked(familyId);
  }
  return familyId;
}

export async function revokeTokenFamily(familyId: string): Promise<void> {
  await query(
    `UPDATE refresh_tokens SET revoked = true WHERE family_id = $1`,
    [familyId]
  );
  await markSessionRevoked(familyId);
}

export async function revokeAllUserTokens(userId: string): Promise<void> {
  const revokedAt = new Date();
  await query(
    `UPDATE refresh_tokens SET revoked = true WHERE user_id = $1`,
    [userId]
  );
  try {
    await query(
      `UPDATE users SET tokens_revoked_at = $1 WHERE id = $2`,
      [revokedAt, userId]
    );
  } catch (err: any) {
    if (err?.code !== '42703') throw err;
  }
  await markUserTokensRevoked(userId, revokedAt.getTime());
}
