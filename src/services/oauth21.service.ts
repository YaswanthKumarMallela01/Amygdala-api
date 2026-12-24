import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { query } from '../db/client';
import { hashToken } from '../utils/crypto';
import { computeKeyId, TOKEN_TYP_ACCESS } from './jwt.service';

export const OAUTH_CODE_TTL_SECONDS = 5 * 60; // 5 minutes
export const OAUTH_ACCESS_TOKEN_TTL_SECONDS = 15 * 60; // 15 minutes
export const OAUTH_REFRESH_TOKEN_TTL_SECONDS = 30 * 24 * 60 * 60; // 30 days
export const SUPPORTED_SCOPES = [
  'mcp:tools:list',
  'mcp:tools:call',
  'mcp:resources:read',
  'offline_access',
] as const;

export interface ResolvedOAuthClient {
  clientId: string;
  clientName: string;
  redirectUris: string[];
  allowedScopes: string[];
  source: 'registered' | 'cimd';
}

export function buildAuthorizationServerMetadata(issuerRaw: string) {
  const issuer = issuerRaw.replace(/\/$/, '');
  return {
    issuer,
    authorization_endpoint: `${issuer}/oauth/authorize`,
    token_endpoint: `${issuer}/oauth/token`,
    revocation_endpoint: `${issuer}/oauth/revoke`,
    introspection_endpoint: `${issuer}/oauth/introspect`,
    jwks_uri: `${issuer}/.well-known/jwks.json`,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    code_challenge_methods_supported: ['S256'],
    token_endpoint_auth_methods_supported: ['none'],
    authorization_response_iss_parameter_supported: true,
    client_id_metadata_document_supported: true,
    scopes_supported: [...SUPPORTED_SCOPES],
  };
}

export function verifyPkceS256(codeVerifier: string, expectedChallenge: string): boolean {
  if (!codeVerifier || !expectedChallenge) return false;
  if (codeVerifier.length < 43 || codeVerifier.length > 128) return false;
  const computed = crypto.createHash('sha256').update(codeVerifier, 'ascii').digest('base64url');
  const a = Buffer.from(computed, 'utf8');
  const b = Buffer.from(expectedChallenge, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function parseRequestedScopes(rawScope?: string | null): string[] {
  const allowed = new Set<string>(SUPPORTED_SCOPES);
  const parts = String(rawScope || 'mcp:tools:list mcp:tools:call')
    .split(/\s+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const valid = [...new Set(parts.filter((s) => allowed.has(s)))];
  return valid;
}

export function isValidCanonicalResource(raw?: string | null): boolean {
  if (!raw) return false;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return false;
    if (u.hash) return false;
    return true;
  } catch {
    return false;
  }
}

export function appendAuthResponseParams(redirectUri: string, params: Record<string, string>, issuer: string): string {
  const u = new URL(redirectUri);
  for (const [k, v] of Object.entries(params)) {
    u.searchParams.set(k, v);
  }
  // RFC 9207: ALWAYS include `iss` in authorization responses (including errors)
  u.searchParams.set('iss', issuer.replace(/\/$/, ''));
  return u.toString();
}

export function signOAuthAccessToken(params: {
  privateKeyPem: string;
  publicKeyPem: string;
  issuer: string;
  userId: string;
  clientId: string;
  resource: string;
  grantId: string;
  scopes: string[];
  expiresInSeconds?: number;
}): { accessToken: string; jti: string; expiresAt: Date } {
  const ttl = params.expiresInSeconds ?? OAUTH_ACCESS_TOKEN_TTL_SECONDS;
  const jti = crypto.randomUUID();
  const kid = computeKeyId(params.publicKeyPem);
  const expiresAt = new Date(Date.now() + ttl * 1000);
  const issuer = params.issuer.replace(/\/$/, '');

  const accessToken = jwt.sign(
    {
      sub: params.userId,
      azp: params.clientId,
      grant_id: params.grantId,
      scope: params.scopes.join(' '),
      resource: params.resource,
    },
    params.privateKeyPem,
    {
      algorithm: 'RS256',
      expiresIn: ttl,
      issuer,
      audience: params.resource,
      jwtid: jti,
      header: { alg: 'RS256', typ: TOKEN_TYP_ACCESS, kid },
    }
  );
  return { accessToken, jti, expiresAt };
}

export async function createGrantAndAuthCode(params: {
  userId: string;
  clientId: string;
  clientName: string;
  redirectUri: string;
  resource: string;
  scopes: string[];
  codeChallenge: string;
}): Promise<{ grantId: string; code: string; expiresAt: Date }> {
  const grantRes = await query(
    `INSERT INTO oauth_agent_grants (user_id, client_id, client_name, resource, scopes)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING id`,
    [params.userId, params.clientId, params.clientName, params.resource, params.scopes]
  );
  const grantId = grantRes.rows[0].id as string;
  const code = crypto.randomBytes(32).toString('base64url');
  const codeHash = hashToken(code);
  const expiresAt = new Date(Date.now() + OAUTH_CODE_TTL_SECONDS * 1000);

  await query(
    `INSERT INTO oauth_authorization_codes
       (code_hash, grant_id, user_id, client_id, redirect_uri, resource, scopes, code_challenge, code_challenge_method, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'S256', $9)`,
    [codeHash, grantId, params.userId, params.clientId, params.redirectUri, params.resource, params.scopes, params.codeChallenge, expiresAt]
  );

  return { grantId, code, expiresAt };
}

export async function revokeGrantCascade(grantId: string, userId?: string): Promise<boolean> {
  const res = userId
    ? await query(
        'UPDATE oauth_agent_grants SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1 AND user_id = $2 RETURNING id',
        [grantId, userId]
      )
    : await query(
        'UPDATE oauth_agent_grants SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1 RETURNING id',
        [grantId]
      );
  if (res.rows.length === 0) return false;
  await query('UPDATE oauth_access_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE grant_id = $1', [grantId]);
  await query('UPDATE oauth_refresh_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE grant_id = $1', [grantId]);
  return true;
}
