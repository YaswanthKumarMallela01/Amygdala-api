import jwt from 'jsonwebtoken';
import crypto from 'crypto';
import { env } from '../config/env';

export const MFA_TOKEN_TTL_SECONDS = 10 * 60; // 10 minutes
export const TOKEN_TYP_ACCESS = 'at+jwt';
export const TOKEN_TYP_MFA = 'mfa+jwt';
export const TOKEN_TYP_OTP = 'otp+jwt';
export const CONSOLE_AUDIENCE = 'amygdala-console';

export type AmygdalaTokenTyp = typeof TOKEN_TYP_ACCESS | typeof TOKEN_TYP_MFA | typeof TOKEN_TYP_OTP;

export function resolveAudience(clientId?: string | null): string {
  return clientId && String(clientId).trim() ? String(clientId).trim() : CONSOLE_AUDIENCE;
}

export interface AccessTokenPayload {
  sub: string;
  email?: string;
  name?: string;
  mfa_verified?: boolean;
  sid?: string;
  scope?: string;
  purpose?: string;
  clientId?: string | null;
  challengeId?: string;
  aud?: string | string[];
  jti?: string;
}

export interface VerifyTokenOptions {
  audience?: string;
  allowLegacyMissingTyp?: boolean;
}

function getHeaderTyp(token: string): string | undefined {
  const decoded = jwt.decode(token, { complete: true }) as { header?: { typ?: string } } | null;
  return decoded?.header?.typ;
}

export function computeKeyId(publicKeyPem: string): string {
  const pub = crypto.createPublicKey(publicKeyPem.replace(/\\n/g, '\n'));
  const jwk = pub.export({ format: 'jwk' }) as { kty: string; n: string; e: string };
  // RFC 7638 canonical JSON thumbprint for RSA public keys
  const canonical = JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  return crypto.createHash('sha256').update(canonical).digest('base64url').slice(0, 24);
}

function parsePreviousPublicKeys(raw?: string): string[] {
  if (!raw || !raw.trim()) return [];
  const trimmed = raw.trim();
  if (trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return parsed.map((k) => String(k || '').replace(/\\n/g, '\n').trim()).filter(Boolean);
      }
    } catch {
      return [];
    }
  }
  if (trimmed.includes('|||')) {
    return trimmed.split('|||').map((k) => k.replace(/\\n/g, '\n').trim()).filter(Boolean);
  }
  // Support multiple PEM blocks separated by commas or whitespace
  const blocks = trimmed.replace(/\\n/g, '\n').match(/-----BEGIN [A-Z ]*PUBLIC KEY-----[\s\S]*?-----END [A-Z ]*PUBLIC KEY-----/g);
  return blocks ? blocks.map((b) => b.trim()) : [];
}

function getKeyring(): { activeKid: string; activePublicKey: string; keysByKid: Map<string, string> } {
  const activePublicKey = env.JWT_PUBLIC_KEY;
  const activeKid = computeKeyId(activePublicKey);
  const keysByKid = new Map<string, string>();
  keysByKid.set(activeKid, activePublicKey);

  const prevList = parsePreviousPublicKeys(env.JWT_PREVIOUS_PUBLIC_KEYS || process.env.JWT_PREVIOUS_PUBLIC_KEYS);
  for (const pem of prevList) {
    try {
      const kid = computeKeyId(pem);
      if (!keysByKid.has(kid)) keysByKid.set(kid, pem);
    } catch {
      // Ignore malformed previous key entries safely
    }
  }
  return { activeKid, activePublicKey, keysByKid };
}

function verifyWithKeyring(
  token: string,
  verifyOpts: jwt.VerifyOptions
): AccessTokenPayload & { iat: number; exp: number; jti?: string } {
  const decodedHeader = jwt.decode(token, { complete: true }) as { header?: { kid?: string } } | null;
  const kid = decodedHeader?.header?.kid;
  const { activePublicKey, keysByKid } = getKeyring();

  if (kid) {
    const keyPem = keysByKid.get(kid);
    if (!keyPem) {
      throw new Error(`Unknown signing key id: ${kid}`);
    }
    return jwt.verify(token, keyPem, verifyOpts) as AccessTokenPayload & { iat: number; exp: number; jti?: string };
  }
  return jwt.verify(token, activePublicKey, verifyOpts) as AccessTokenPayload & { iat: number; exp: number; jti?: string };
}

export function signAccessToken(payload: AccessTokenPayload, maxLifetimeSeconds?: number): string {
  const defaultSeconds = 15 * 60;
  const expiresInSeconds =
    typeof maxLifetimeSeconds === 'number' && Number.isFinite(maxLifetimeSeconds) && maxLifetimeSeconds > 0
      ? Math.max(1, Math.min(defaultSeconds, Math.floor(maxLifetimeSeconds)))
      : defaultSeconds;
  const { aud, jti, ...rest } = payload;
  const resolvedAud = typeof aud === 'string' && aud.trim() ? aud.trim() : resolveAudience(payload.clientId);
  const { activeKid } = getKeyring();
  return jwt.sign(rest, env.JWT_PRIVATE_KEY, {
    algorithm: 'RS256',
    expiresIn: expiresInSeconds,
    issuer: 'amygdala',
    audience: resolvedAud,
    jwtid: jti || crypto.randomUUID(),
    header: { alg: 'RS256', typ: TOKEN_TYP_ACCESS, kid: activeKid },
  });
}

export function signMfaChallengeToken(
  userId: string,
  clientId?: string | null
): { mfaToken: string; jti: string; expiresAt: string } {
  const expiresAt = new Date(Date.now() + MFA_TOKEN_TTL_SECONDS * 1000).toISOString();
  const jti = crypto.randomUUID();
  const { activeKid } = getKeyring();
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
      audience: resolveAudience(clientId),
      jwtid: jti,
      header: { alg: 'RS256', typ: TOKEN_TYP_MFA, kid: activeKid },
    }
  );
  return { mfaToken, jti, expiresAt };
}

export function signOtpChallengeToken(
  payload: {
    sub: string;
    scope: 'login_otp' | 'signup_otp' | 'project_otp';
    clientId?: string | null;
    challengeId?: string;
    email?: string;
    purpose?: string;
  },
  expiresInSeconds: number
): { otpToken: string; jti: string; expiresAt: string } {
  const safeTtl = Math.max(1, Math.floor(expiresInSeconds));
  const expiresAt = new Date(Date.now() + safeTtl * 1000).toISOString();
  const jti = crypto.randomUUID();
  const { activeKid } = getKeyring();
  const otpToken = jwt.sign(
    {
      ...payload,
      clientId: payload.clientId || null,
    },
    env.JWT_PRIVATE_KEY,
    {
      algorithm: 'RS256',
      expiresIn: safeTtl,
      issuer: 'amygdala',
      audience: resolveAudience(payload.clientId),
      jwtid: jti,
      header: { alg: 'RS256', typ: TOKEN_TYP_OTP, kid: activeKid },
    }
  );
  return { otpToken, jti, expiresAt };
}

export function verifyTokenWithType(
  token: string,
  expectedTyp: AmygdalaTokenTyp,
  opts: VerifyTokenOptions = {}
): AccessTokenPayload & { iat: number; exp: number; jti?: string } {
  const typ = getHeaderTyp(token);
  if (typ !== expectedTyp && !(opts.allowLegacyMissingTyp && (!typ || typ === 'JWT'))) {
    throw new Error(`Invalid token type header: expected ${expectedTyp}`);
  }
  const verifyOpts: jwt.VerifyOptions = {
    algorithms: ['RS256'],
    issuer: 'amygdala',
  };
  if (opts.audience) {
    verifyOpts.audience = opts.audience;
  }
  return verifyWithKeyring(token, verifyOpts);
}

export function verifyAccessToken(
  token: string,
  opts: VerifyTokenOptions = {}
): AccessTokenPayload & { iat: number; exp: number; jti?: string } {
  return verifyTokenWithType(token, TOKEN_TYP_ACCESS, opts);
}

export function verifyOtpChallengeToken(
  token: string,
  expectedScope?: 'login_otp' | 'signup_otp' | 'project_otp',
  opts: VerifyTokenOptions = {}
): AccessTokenPayload & { iat: number; exp: number; jti?: string } {
  const decoded = verifyTokenWithType(token, TOKEN_TYP_OTP, { ...opts, allowLegacyMissingTyp: opts.allowLegacyMissingTyp });
  if (expectedScope && decoded.scope !== expectedScope) {
    throw new Error(`Invalid OTP token scope: expected ${expectedScope}`);
  }
  return decoded;
}

export function verifyMfaOrAccessToken(
  token: string,
  opts: VerifyTokenOptions = {}
): {
  ok: true;
  tokenKind: 'mfa' | 'access';
  decoded: AccessTokenPayload & { iat: number; exp: number; jti?: string };
} | {
  ok: false;
  code: 'MFA_TOKEN_EXPIRED' | 'MFA_TOKEN_INVALID';
  error: string;
} {
  try {
    const typ = getHeaderTyp(token);
    if (typ === TOKEN_TYP_OTP) {
      return {
        ok: false,
        code: 'MFA_TOKEN_INVALID',
        error: 'Invalid MFA verification token. Please sign in again.',
      };
    }
    const verifyOpts: jwt.VerifyOptions = {
      algorithms: ['RS256'],
      issuer: 'amygdala',
    };
    if (opts.audience) {
      verifyOpts.audience = opts.audience;
    }
    const decoded = verifyWithKeyring(token, verifyOpts);
    const isMfa = typ === TOKEN_TYP_MFA || decoded.scope === 'mfa' || decoded.purpose === 'mfa_pending';
    if (!isMfa && typ && typ !== TOKEN_TYP_ACCESS && typ !== 'JWT') {
      return {
        ok: false,
        code: 'MFA_TOKEN_INVALID',
        error: 'Invalid MFA verification token. Please sign in again.',
      };
    }
    return { ok: true, tokenKind: isMfa ? 'mfa' : 'access', decoded };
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
  const { keysByKid } = getKeyring();
  const keys: any[] = [];
  for (const [kid, pem] of keysByKid.entries()) {
    const publicKey = crypto.createPublicKey(pem);
    const jwk = publicKey.export({ format: 'jwk' });
    keys.push({
      ...jwk,
      alg: 'RS256',
      use: 'sig',
      kid,
    });
  }
  return { keys };
}
