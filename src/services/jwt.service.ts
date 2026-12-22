import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import { env } from '../config/env';

export interface AccessTokenPayload {
  sub: string;
  email: string;
  name?: string;
  mfa_verified?: boolean;
  sid?: string;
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

export function verifyAccessToken(token: string): AccessTokenPayload & { iat: number; exp: number } {
  return jwt.verify(token, env.JWT_PUBLIC_KEY, {
    algorithms: ['RS256'],
    issuer: 'amygdala'
  }) as AccessTokenPayload & { iat: number; exp: number };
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
