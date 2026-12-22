import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import { env } from '../config/env';

export const MFA_TOKEN_TTL_SECONDS = 10 * 60; // 10 minutes

export interface AccessTokenPayload {
  sub: string;
  email?: string;
  name?: string;
  mfa_verified?: boolean;
  sid?: string;
  scope?: string;
  purpose?: string;
  clientId?: string | null;
}

export function signAccessToken(payload: AccessTokenPayload, maxLifetimeSeconds?: number): string {
  const defaultSeconds = 15 * 60;
  const expiresInSeconds =
    typeof maxLifetimeSeconds === 'number' && Number.isFinite(maxLifetimeSeconds) && maxLifetimeSeconds > 0
      ? Math.max(1, Math.min(defaultSeconds, Math.floor(maxLifetimeSeconds)))
      : defaultSeconds;
  return jwt.sign(payload, env.JWT_PRIVATE_KEY, {
    algorithm: 'RS256',
    expiresIn: expiresInSeconds,
    issuer: 'amygdala'
  });
}

export function signMfaChallengeToken(
  userId: string,
  clientId?: string | null
): { mfaToken: string; expiresAt: string } {
  const expiresAt = new Date(Date.now() + MFA_TOKEN_TTL_SECONDS * 1000).toISOString();
  const mfaToken = jwt.sign(
    {
      sub: userId,
      scope: 'mfa',
      purpose: 'mfa_pending',
      clientId: clientId || null,
    },
    env.JWT_PRIVATE_KEY,
    {
      algorithm: 'RS256',
      expiresIn: MFA_TOKEN_TTL_SECONDS,
      issuer: 'amygdala',
    }
  );
  return { mfaToken, expiresAt };
}

export function verifyAccessToken(token: string): AccessTokenPayload & { iat: number; exp: number } {
  return jwt.verify(token, env.JWT_PUBLIC_KEY, {
    algorithms: ['RS256'],
    issuer: 'amygdala'
  }) as AccessTokenPayload & { iat: number; exp: number };
}

export function verifyMfaOrAccessToken(token: string): {
  ok: true;
  decoded: AccessTokenPayload & { iat: number; exp: number };
} | {
  ok: false;
  code: 'MFA_TOKEN_EXPIRED' | 'MFA_TOKEN_INVALID';
  error: string;
} {
  try {
    const decoded = jwt.verify(token, env.JWT_PUBLIC_KEY, {
      algorithms: ['RS256'],
      issuer: 'amygdala',
    }) as AccessTokenPayload & { iat: number; exp: number };
    return { ok: true, decoded };
  } catch (err: any) {
    if (err?.name === 'TokenExpiredError') {
      return {
        ok: false,
        code: 'MFA_TOKEN_EXPIRED',
        error: 'Your MFA verification session expired. Please sign in again.',
      };
    }
    return {
      ok: false,
      code: 'MFA_TOKEN_INVALID',
      error: 'Invalid MFA verification token. Please sign in again.',
    };
  }
}

export function getJWKS(): { keys: any[] } {
  const publicKey = crypto.createPublicKey(env.JWT_PUBLIC_KEY);
  const jwk = publicKey.export({ format: 'jwk' });
  return {
    keys: [
      {
        ...jwk,
        alg: 'RS256',
        use: 'sig',
        kid: 'amygdala-key-1'
      }
    ]
  };
}
