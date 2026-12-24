import express, { Router } from 'express';
import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import { query, withTransaction } from '../db/client';
import { env } from '../config/env';
import { hashToken } from '../utils/crypto';
import { verifyPassword } from '../services/password.service';
import { getUserOrEmailBlockStatus } from '../services/block.service';
import { verifyAccessToken, signAccessToken, CONSOLE_AUDIENCE, computeKeyId } from '../services/jwt.service';
import {
  parseCookieHeader,
  CONSOLE_SESSION_COOKIE_NAME,
  OAUTH_CSRF_COOKIE_NAME,
  setConsoleSessionCookie,
  setOAuthCsrfCookie,
} from '../utils/cookies';
import { isExactOriginAllowed, shouldAllowDevLocalhost } from '../utils/origins';
import {
  OAUTH_CODE_TTL_SECONDS,
  OAUTH_ACCESS_TOKEN_TTL_SECONDS,
  OAUTH_REFRESH_TOKEN_TTL_SECONDS,
  verifyPkceS256,
  parseRequestedScopes,
  isValidCanonicalResource,
  appendAuthResponseParams,
  signOAuthAccessToken,
  revokeGrantCascade,
  type ResolvedOAuthClient,
} from '../services/oauth21.service';
import { recordAuditEvent } from '../services/audit.service';
import { fetchCimdDocument } from '../services/cimd.service';
import { logger } from '../utils/logger';

export type ClientResolverFn = (clientId: string) => Promise<ResolvedOAuthClient | null>;

let cimdResolver: ClientResolverFn | null = (clientId) => fetchCimdDocument(clientId);
export function registerCimdResolver(fn: ClientResolverFn): void {
  cimdResolver = fn;
}

export async function resolveOAuthClient(clientId: string): Promise<ResolvedOAuthClient | null> {
  if (!clientId) return null;
  if (clientId.startsWith('https://') && cimdResolver) {
    return cimdResolver(clientId);
  }
  const res = await query(
    'SELECT client_id, client_name, redirect_uris, allowed_scopes FROM oauth_clients WHERE client_id = $1 LIMIT 1',
    [clientId]
  );
  if (res.rows.length === 0) return null;
  const row = res.rows[0];
  return {
    clientId: row.client_id,
    clientName: row.client_name,
    redirectUris: Array.isArray(row.redirect_uris) ? row.redirect_uris : [],
    allowedScopes: Array.isArray(row.allowed_scopes) ? row.allowed_scopes : [],
    source: 'registered',
  };
}

function escapeHtml(s: string): string {
  return String(s).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c] || c));
}

function csrfEqual(a: string, b: string): boolean {
  if (!a || !b) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getOrCreateCsrfToken(req: express.Request, res: express.Response): string {
  const cookies = parseCookieHeader(req.headers.cookie);
  const existing = cookies[OAUTH_CSRF_COOKIE_NAME];
  if (existing && existing.length >= 24) {
    return existing;
  }
  const fresh = crypto.randomBytes(24).toString('base64url');
  setOAuthCsrfCookie(req, res, fresh);
  return fresh;
}

function verifyBrowserCsrf(req: express.Request): boolean {
  const cookies = parseCookieHeader(req.headers.cookie);
  const cookieCsrf = cookies[OAUTH_CSRF_COOKIE_NAME] || '';
  const bodyCsrf = String(req.body?._csrf || '');
  if (!csrfEqual(cookieCsrf, bodyCsrf)) return false;

  const origin = req.header('origin');
  if (origin) {
    return isExactOriginAllowed(origin, [], {
      appOrigin: env.APP_BASE_URL,
      allowDevLocalhost: shouldAllowDevLocalhost(),
    });
  }
  return true;
}

function extractConsoleUser(req: express.Request): { sub: string; email?: string; viaCookie: boolean } | null {
  const auth = req.header('authorization');
  if (auth && auth.startsWith('Bearer ')) {
    const token = auth.slice(7).trim();
    try {
      const dec = verifyAccessToken(token, { audience: CONSOLE_AUDIENCE });
      return { sub: dec.sub, email: dec.email, viaCookie: false };
    } catch {
      return null;
    }
  }
  const cookies = parseCookieHeader(req.headers.cookie);
  const cookieToken = cookies[CONSOLE_SESSION_COOKIE_NAME];
  if (cookieToken) {
    try {
      const dec = verifyAccessToken(cookieToken, { audience: CONSOLE_AUDIENCE });
      return { sub: dec.sub, email: dec.email, viaCookie: true };
    } catch {
      return null;
    }
  }
  return null;
}

function renderSignInPage(params: {
  client: ResolvedOAuthClient;
  redirectUri: string;
  state: string;
  scopes: string[];
  resource: string;
  codeChallenge: string;
  csrfToken: string;
  errorMessage?: string;
}) {
  const errHtml = params.errorMessage
    ? `<div class="err">${escapeHtml(params.errorMessage)}</div>`
    : '';
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign In to Authorize ${escapeHtml(params.client.clientName)} — Amygdala</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f8fafc;color:#0f172a;font-family:system-ui,sans-serif;padding:24px}.card{max-width:420px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px;box-shadow:0 8px 30px rgba(15,23,42,.08)}h1{font-size:20px;margin:0 0 6px}p{font-size:13.5px;color:#475569;margin:0 0 16px}label{display:block;font-size:12.5px;font-weight:600;margin:10px 0 4px}input{width:100%;box-sizing:border-box;padding:10px 12px;border:1px solid #cbd5e1;border-radius:8px;font-size:14px}button{width:100%;margin-top:16px;padding:11px;border-radius:8px;border:0;background:#0f766e;color:#fff;font-weight:600;font-size:14px;cursor:pointer}.err{background:#fef2f2;color:#b91c1c;border:1px solid #fecaca;padding:10px;border-radius:8px;font-size:13px;margin-bottom:12px}</style>
</head><body><div class="card">
<h1>Sign in to Amygdala</h1>
<p>Sign in to review and approve access for <strong>${escapeHtml(params.client.clientName)}</strong>.</p>
${errHtml}
<form method="POST" action="/oauth/login">
  <input type="hidden" name="_csrf" value="${escapeHtml(params.csrfToken)}">
  <input type="hidden" name="client_id" value="${escapeHtml(params.client.clientId)}">
  <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}">
  <input type="hidden" name="state" value="${escapeHtml(params.state)}">
  <input type="hidden" name="scope" value="${escapeHtml(params.scopes.join(' '))}">
  <input type="hidden" name="resource" value="${escapeHtml(params.resource)}">
  <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}">
  <input type="hidden" name="code_challenge_method" value="S256">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="email" required>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign In &amp; Continue</button>
</form>
</div></body></html>`;
}

function renderConsentPage(params: {
  client: ResolvedOAuthClient;
  userEmail?: string;
  redirectUri: string;
  state: string;
  scopes: string[];
  resource: string;
  codeChallenge: string;
  csrfToken: string;
}) {
  const scopeListHtml = params.scopes.map((s) => `<li><code>${escapeHtml(s)}</code></li>`).join('');
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Authorize ${escapeHtml(params.client.clientName)} — Amygdala</title>
<style>body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f8fafc;color:#0f172a;font-family:system-ui,sans-serif;padding:24px}.card{max-width:440px;width:100%;background:#fff;border:1px solid #e2e8f0;border-radius:14px;padding:28px;box-shadow:0 8px 30px rgba(15,23,42,.08)}h1{font-size:20px;margin:0 0 8px}p{font-size:14px;color:#475569;margin:0 0 14px}ul{padding-left:20px;margin:12px 0 20px}li{margin:6px 0}.meta{font-size:12px;color:#64748b;word-break:break-all;background:#f1f5f9;padding:8px 10px;border-radius:8px;margin-bottom:14px}.actions{display:flex;gap:10px}button{flex:1;padding:11px;border-radius:8px;border:0;font-weight:600;cursor:pointer}.approve{background:#0f766e;color:#fff}.deny{background:#e2e8f0;color:#0f172a}</style>
</head><body><div class="card">
<h1>Authorize AI Agent</h1>
<p><strong>${escapeHtml(params.client.clientName)}</strong> requests delegated access${params.userEmail ? ` as <strong>${escapeHtml(params.userEmail)}</strong>` : ''}.</p>
<div class="meta"><strong>Client:</strong> ${escapeHtml(params.client.clientId)}<br><strong>Resource:</strong> ${escapeHtml(params.resource)}</div>
<p>Requested permissions:</p><ul>${scopeListHtml}</ul>
<form method="POST" action="/oauth/authorize" id="consentForm">
  <input type="hidden" name="_csrf" value="${escapeHtml(params.csrfToken)}">
  <input type="hidden" name="client_id" value="${escapeHtml(params.client.clientId)}">
  <input type="hidden" name="redirect_uri" value="${escapeHtml(params.redirectUri)}">
  <input type="hidden" name="state" value="${escapeHtml(params.state)}">
  <input type="hidden" name="scope" value="${escapeHtml(params.scopes.join(' '))}">
  <input type="hidden" name="resource" value="${escapeHtml(params.resource)}">
  <input type="hidden" name="code_challenge" value="${escapeHtml(params.codeChallenge)}">
  <input type="hidden" name="code_challenge_method" value="S256">
  <div class="actions">
    <button type="submit" name="decision" value="deny" class="deny">Deny</button>
    <button type="submit" name="decision" value="approve" class="approve">Approve Access</button>
  </div>
</form>
</div></body></html>`;
}

const router = Router();
router.use(express.urlencoded({ extended: false }));

// POST /oauth/login - Browser sign-in for OAuth consent flow (CSRF protected, sets HttpOnly cookie)
router.post('/login', async (req, res) => {
  const body = req.body || {};
  if (!verifyBrowserCsrf(req)) {
    return res.status(403).json({ error: 'Invalid CSRF token', code: 'CSRF_INVALID' });
  }

  const email = String(body.email || '').trim();
  const password = String(body.password || '');
  const clientId = String(body.client_id || '').trim();
  const redirectUri = String(body.redirect_uri || '').trim();
  const state = String(body.state || '').trim();
  const scopeRaw = String(body.scope || 'mcp:tools:list mcp:tools:call').trim();
  const resource = String(body.resource || '').trim();
  const codeChallenge = String(body.code_challenge || '').trim();
  const codeChallengeMethod = String(body.code_challenge_method || '').trim();

  const client = await resolveOAuthClient(clientId).catch(() => null);
  if (!client || !client.redirectUris.includes(redirectUri) || codeChallengeMethod !== 'S256' || !isValidCanonicalResource(resource)) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'Invalid OAuth authorization parameters.' });
  }
  const scopes = parseRequestedScopes(scopeRaw).filter(
    (s) => client.allowedScopes.length === 0 || client.allowedScopes.includes(s)
  );
  const csrfToken = getOrCreateCsrfToken(req, res);

  const uRes = await query(
    'SELECT id, email, name, password_hash FROM users WHERE LOWER(email) = LOWER($1) AND client_id IS NULL LIMIT 1',
    [email]
  );
  const user = uRes.rows[0];
  if (!user || !user.password_hash || !(await verifyPassword(user.password_hash, password))) {
    return res.status(401).setHeader('Content-Type', 'text/html; charset=utf-8').send(
      renderSignInPage({
        client,
        redirectUri,
        state,
        scopes,
        resource,
        codeChallenge,
        csrfToken,
        errorMessage: 'Invalid email or password.',
      })
    );
  }

  const block = await getUserOrEmailBlockStatus({ userId: user.id, email: user.email, clientId: null });
  if (block.blocked) {
    return res.status(403).setHeader('Content-Type', 'text/html; charset=utf-8').send(
      renderSignInPage({
        client,
        redirectUri,
        state,
        scopes,
        resource,
        codeChallenge,
        csrfToken,
        errorMessage: 'This account has been blocked by Amygdala.',
      })
    );
  }

  const accessToken = signAccessToken(
    { sub: user.id, email: user.email, name: user.name || undefined, mfa_verified: true, clientId: null },
    15 * 60
  );
  setConsoleSessionCookie(req, res, accessToken);

  const qs = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: redirectUri,
    resource,
    scope: scopes.join(' '),
    code_challenge: codeChallenge,
    code_challenge_method: 'S256',
    ...(state ? { state } : {}),
  });
  return res.redirect(`/oauth/authorize?${qs.toString()}`);
});

// GET /oauth/authorize - Sign-in gate (if needed) + CSRF-protected consent screen
router.get('/authorize', async (req, res) => {
  const issuer = env.APP_BASE_URL.replace(/\/$/, '');
  const clientId = String(req.query.client_id || '').trim();
  const redirectUri = String(req.query.redirect_uri || '').trim();
  const responseType = String(req.query.response_type || '').trim();
  const state = String(req.query.state || '').trim();
  const scopeRaw = String(req.query.scope || 'mcp:tools:list mcp:tools:call').trim();
  const resource = String(req.query.resource || '').trim();
  const codeChallenge = String(req.query.code_challenge || '').trim();
  const codeChallengeMethod = String(req.query.code_challenge_method || '').trim();

  if (responseType !== 'code') {
    return res.status(400).json({ error: 'unsupported_response_type', error_description: 'Only response_type=code is supported.' });
  }
  if (!codeChallenge || codeChallengeMethod !== 'S256') {
    return res.status(400).json({ error: 'invalid_request', error_description: 'PKCE code_challenge with method S256 is required.' });
  }
  if (!isValidCanonicalResource(resource)) {
    return res.status(400).json({ error: 'invalid_target', error_description: 'A valid canonical resource URI (RFC 8707) is required.' });
  }

  let client: ResolvedOAuthClient | null = null;
  try {
    client = await resolveOAuthClient(clientId);
  } catch (err: any) {
    logger.warn({ err, clientId }, 'OAuth client resolution failed');
    return res.status(400).json({ error: 'invalid_client', error_description: err?.message || 'Could not resolve client metadata.' });
  }
  if (!client) {
    return res.status(400).json({ error: 'invalid_client', error_description: 'Unknown or invalid client_id.' });
  }
  if (!client.redirectUris.includes(redirectUri)) {
    return res.status(400).json({ error: 'invalid_redirect_uri', error_description: 'redirect_uri does not exactly match registered client metadata.' });
  }

  const scopes = parseRequestedScopes(scopeRaw).filter(
    (s) => client!.allowedScopes.length === 0 || client!.allowedScopes.includes(s)
  );
  if (scopes.length === 0) {
    const errUrl = appendAuthResponseParams(redirectUri, { error: 'invalid_scope', ...(state ? { state } : {}) }, issuer);
    return res.redirect(errUrl);
  }

  const csrfToken = getOrCreateCsrfToken(req, res);
  const user = extractConsoleUser(req);
  if (!user) {
    return res.setHeader('Content-Type', 'text/html; charset=utf-8').send(
      renderSignInPage({ client, redirectUri, state, scopes, resource, codeChallenge, csrfToken })
    );
  }

  // Chromium enforces CSP form-action from the submitting page on 302 redirects after form POST.
  // Permit ONLY the exact validated redirect_uri origin on the consent screen.
  const cbOrigin = new URL(redirectUri).origin;
  res.setHeader(
    'Content-Security-Policy',
    `default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' ${cbOrigin}`
  );
  return res.setHeader('Content-Type', 'text/html; charset=utf-8').send(
    renderConsentPage({
      client,
      userEmail: user.email,
      redirectUri,
      state,
      scopes,
      resource,
      codeChallenge,
      csrfToken,
    })
  );
});

// POST /oauth/authorize - Approves or denies consent (CSRF strictly enforced for browser sessions)
router.post('/authorize', async (req, res) => {
  const issuer = env.APP_BASE_URL.replace(/\/$/, '');
  const body = req.body || {};
  const user = extractConsoleUser(req);

  // Enforce CSRF token on all browser cookie-authenticated submissions
  if (!user || user.viaCookie) {
    if (!verifyBrowserCsrf(req)) {
      return res.status(403).json({ error: 'Invalid CSRF token', code: 'CSRF_INVALID' });
    }
  }

  const clientId = String(body.client_id || '').trim();
  const redirectUri = String(body.redirect_uri || '').trim();
  const state = String(body.state || '').trim();
  const scopeRaw = String(body.scope || 'mcp:tools:list mcp:tools:call').trim();
  const resource = String(body.resource || '').trim();
  const codeChallenge = String(body.code_challenge || '').trim();
  const codeChallengeMethod = String(body.code_challenge_method || '').trim();
  const decision = String(body.decision || 'approve').trim();

  if (!codeChallenge || codeChallengeMethod !== 'S256') {
    return res.status(400).json({ error: 'invalid_request', error_description: 'PKCE S256 is required.' });
  }
  if (!isValidCanonicalResource(resource)) {
    return res.status(400).json({ error: 'invalid_target', error_description: 'Valid canonical resource URI required.' });
  }

  let client: ResolvedOAuthClient | null = null;
  try {
    client = await resolveOAuthClient(clientId);
  } catch (err: any) {
    return res.status(400).json({ error: 'invalid_client', error_description: err?.message || 'Could not resolve client.' });
  }
  if (!client || !client.redirectUris.includes(redirectUri)) {
    return res.status(400).json({ error: 'invalid_request', error_description: 'Invalid client_id or redirect_uri.' });
  }

  if (decision === 'deny') {
    const denyUrl = appendAuthResponseParams(redirectUri, { error: 'access_denied', ...(state ? { state } : {}) }, issuer);
    const cbOrigin = new URL(redirectUri).origin;
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' ${cbOrigin}`
    );
    return res.redirect(denyUrl);
  }

  if (!user) {
    return res.status(401).json({ error: 'unauthorized', error_description: 'Sign in with a valid Amygdala session to approve consent.' });
  }

  const scopes = parseRequestedScopes(scopeRaw).filter(
    (s) => client!.allowedScopes.length === 0 || client!.allowedScopes.includes(s)
  );
  if (scopes.length === 0) {
    const errUrl = appendAuthResponseParams(redirectUri, { error: 'invalid_scope', ...(state ? { state } : {}) }, issuer);
    return res.redirect(errUrl);
  }

  try {
    const { grantId, code } = await withTransaction(async (db) => {
      const grantRes = await db.query(
        `INSERT INTO oauth_agent_grants (user_id, client_id, client_name, resource, scopes)
         VALUES ($1, $2, $3, $4, $5)
         RETURNING id`,
        [user.sub, client!.clientId, client!.clientName, resource, scopes]
      );
      const gid = grantRes.rows[0].id as string;
      const rawCode = crypto.randomBytes(32).toString('base64url');
      const codeHash = hashToken(rawCode);
      const expiresAt = new Date(Date.now() + OAUTH_CODE_TTL_SECONDS * 1000);
      await db.query(
        `INSERT INTO oauth_authorization_codes
           (code_hash, grant_id, user_id, client_id, redirect_uri, resource, scopes, code_challenge, code_challenge_method, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'S256', $9)`,
        [codeHash, gid, user.sub, client!.clientId, redirectUri, resource, scopes, codeChallenge, expiresAt]
      );
      return { grantId: gid, code: rawCode };
    });

    await recordAuditEvent({
      req,
      eventType: 'oauth.grant_created',
      actorUserId: user.sub,
      targetUserId: user.sub,
      clientId: null,
      outcome: 'success',
      metadata: { grantId, oauthClientId: client.clientId, resource, scopes, source: client.source },
    });
    const callbackUrl = appendAuthResponseParams(redirectUri, { code, ...(state ? { state } : {}) }, issuer);
    if (req.header('accept')?.includes('application/json')) {
      return res.json({ redirectUrl: callbackUrl, code, state: state || undefined, iss: issuer, grantId });
    }
    // Chromium enforces CSP form-action on 302 redirects resulting from form POSTs.
    // Permit ONLY the exact validated redirect_uri origin (no wildcards).
    const cbOrigin = new URL(redirectUri).origin;
    res.setHeader(
      'Content-Security-Policy',
      `default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'self'; form-action 'self' ${cbOrigin}`
    );
    return res.redirect(callbackUrl);
  } catch (err) {
    logger.error({ err }, 'OAuth authorize error');
    return res.status(500).json({ error: 'server_error' });
  }
});

// POST /oauth/token - authorization_code (PKCE S256) & refresh_token exchange
router.post('/token', async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  const issuer = env.APP_BASE_URL.replace(/\/$/, '');
  const body = req.body || {};
  const grantType = String(body.grant_type || '').trim();

  try {
    if (grantType === 'authorization_code') {
      const code = String(body.code || '').trim();
      const redirectUri = String(body.redirect_uri || '').trim();
      const clientId = String(body.client_id || '').trim();
      const codeVerifier = String(body.code_verifier || '').trim();
      const resource = String(body.resource || '').trim();

      if (!code || !redirectUri || !clientId || !codeVerifier) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'code, redirect_uri, client_id, and code_verifier are required.' });
      }

      const codeHash = hashToken(code);
      const consumed = await query(
        `UPDATE oauth_authorization_codes
         SET used_at = now()
         WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
         RETURNING grant_id, user_id, client_id, redirect_uri, resource, scopes, code_challenge`,
        [codeHash]
      );
      if (consumed.rows.length === 0) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Authorization code is invalid, expired, or already used.' });
      }
      const row = consumed.rows[0];
      if (row.client_id !== clientId || row.redirect_uri !== redirectUri) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'client_id or redirect_uri mismatch.' });
      }
      if (resource && resource !== row.resource) {
        return res.status(400).json({ error: 'invalid_target', error_description: 'resource does not match the authorized target.' });
      }
      if (!verifyPkceS256(codeVerifier, row.code_challenge)) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'PKCE code_verifier check failed.' });
      }

      const grantCheck = await query('SELECT revoked_at FROM oauth_agent_grants WHERE id = $1', [row.grant_id]);
      if (grantCheck.rows.length === 0 || grantCheck.rows[0].revoked_at) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Grant has been revoked.' });
      }

      const scopes: string[] = Array.isArray(row.scopes) ? row.scopes : [];
      const issued = signOAuthAccessToken({
        privateKeyPem: env.JWT_PRIVATE_KEY,
        publicKeyPem: env.JWT_PUBLIC_KEY,
        issuer,
        userId: row.user_id,
        clientId: row.client_id,
        resource: row.resource,
        grantId: row.grant_id,
        scopes,
      });

      let refreshToken: string | undefined;
      await withTransaction(async (db) => {
        await db.query(
          `INSERT INTO oauth_access_tokens (jti, grant_id, user_id, client_id, resource, scopes, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [issued.jti, row.grant_id, row.user_id, row.client_id, row.resource, scopes, issued.expiresAt]
        );
        await db.query('UPDATE oauth_agent_grants SET last_used_at = now() WHERE id = $1', [row.grant_id]);
        if (scopes.includes('offline_access')) {
          refreshToken = crypto.randomBytes(32).toString('base64url');
          const rtExp = new Date(Date.now() + OAUTH_REFRESH_TOKEN_TTL_SECONDS * 1000);
          await db.query(
            `INSERT INTO oauth_refresh_tokens (token_hash, grant_id, user_id, client_id, resource, scopes, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7)`,
            [hashToken(refreshToken), row.grant_id, row.user_id, row.client_id, row.resource, scopes, rtExp]
          );
        }
      });

      await recordAuditEvent({
        req,
        eventType: 'oauth.token_issued',
        actorUserId: row.user_id,
        targetUserId: row.user_id,
        clientId: null,
        outcome: 'success',
        metadata: { grantId: row.grant_id, oauthClientId: row.client_id, resource: row.resource, scopes },
      });

      return res.json({
        access_token: issued.accessToken,
        token_type: 'Bearer',
        expires_in: OAUTH_ACCESS_TOKEN_TTL_SECONDS,
        scope: scopes.join(' '),
        resource: row.resource,
        ...(refreshToken ? { refresh_token: refreshToken } : {}),
      });
    }

    if (grantType === 'refresh_token') {
      const rtRaw = String(body.refresh_token || '').trim();
      const clientId = String(body.client_id || '').trim();
      if (!rtRaw || !clientId) {
        return res.status(400).json({ error: 'invalid_request', error_description: 'refresh_token and client_id are required.' });
      }
      const rtHash = hashToken(rtRaw);
      const consumed = await query(
        `UPDATE oauth_refresh_tokens
         SET revoked_at = now()
         WHERE token_hash = $1 AND client_id = $2 AND revoked_at IS NULL AND expires_at > now()
         RETURNING grant_id, user_id, client_id, resource, scopes`,
        [rtHash, clientId]
      );
      if (consumed.rows.length === 0) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Refresh token is invalid, expired, or revoked.' });
      }
      const row = consumed.rows[0];
      const grantCheck = await query('SELECT revoked_at FROM oauth_agent_grants WHERE id = $1', [row.grant_id]);
      if (grantCheck.rows.length === 0 || grantCheck.rows[0].revoked_at) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Grant has been revoked.' });
      }
      const scopes: string[] = Array.isArray(row.scopes) ? row.scopes : [];
      const issued = signOAuthAccessToken({
        privateKeyPem: env.JWT_PRIVATE_KEY,
        publicKeyPem: env.JWT_PUBLIC_KEY,
        issuer,
        userId: row.user_id,
        clientId: row.client_id,
        resource: row.resource,
        grantId: row.grant_id,
        scopes,
      });
      const newRt = crypto.randomBytes(32).toString('base64url');
      await withTransaction(async (db) => {
        await db.query(
          `INSERT INTO oauth_access_tokens (jti, grant_id, user_id, client_id, resource, scopes, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [issued.jti, row.grant_id, row.user_id, row.client_id, row.resource, scopes, issued.expiresAt]
        );
        await db.query(
          `INSERT INTO oauth_refresh_tokens (token_hash, grant_id, user_id, client_id, resource, scopes, expires_at)
           VALUES ($1, $2, $3, $4, $5, $6, $7)`,
          [hashToken(newRt), row.grant_id, row.user_id, row.client_id, row.resource, scopes, new Date(Date.now() + OAUTH_REFRESH_TOKEN_TTL_SECONDS * 1000)]
        );
      });
      return res.json({
        access_token: issued.accessToken,
        token_type: 'Bearer',
        expires_in: OAUTH_ACCESS_TOKEN_TTL_SECONDS,
        refresh_token: newRt,
        scope: scopes.join(' '),
        resource: row.resource,
      });
    }

    return res.status(400).json({ error: 'unsupported_grant_type' });
  } catch (err) {
    logger.error({ err }, 'OAuth token error');
    return res.status(500).json({ error: 'server_error' });
  }
});

// POST /oauth/revoke (RFC 7009)
router.post('/revoke', async (req, res) => {
  const token = String(req.body?.token || '').trim();
  if (!token) return res.status(200).json({});
  try {
    const tokenHash = hashToken(token);
    const rtRes = await query('SELECT grant_id, user_id FROM oauth_refresh_tokens WHERE token_hash = $1 LIMIT 1', [tokenHash]);
    if (rtRes.rows.length > 0) {
      await revokeGrantCascade(rtRes.rows[0].grant_id);
      await recordAuditEvent({
        req,
        eventType: 'oauth.grant_revoked',
        actorUserId: rtRes.rows[0].user_id,
        targetUserId: rtRes.rows[0].user_id,
        outcome: 'success',
        metadata: { grantId: rtRes.rows[0].grant_id, via: 'rfc7009_refresh_token' },
      });
      return res.status(200).json({});
    }
    const decoded = jwt.decode(token) as { jti?: string; grant_id?: string; sub?: string } | null;
    if (decoded?.grant_id) {
      await revokeGrantCascade(decoded.grant_id);
      await recordAuditEvent({
        req,
        eventType: 'oauth.grant_revoked',
        actorUserId: decoded.sub || null,
        targetUserId: decoded.sub || null,
        outcome: 'success',
        metadata: { grantId: decoded.grant_id, via: 'rfc7009_access_token' },
      });
    } else if (decoded?.jti) {
      await query('UPDATE oauth_access_tokens SET revoked_at = COALESCE(revoked_at, now()) WHERE jti = $1', [decoded.jti]);
    }
  } catch (err) {
    logger.warn({ err }, 'OAuth revoke warning');
  }
  return res.status(200).json({});
});

// POST /oauth/introspect (RFC 7662)
router.post('/introspect', async (req, res) => {
  const token = String(req.body?.token || '').trim();
  const expectedResource = String(req.body?.resource || '').trim();
  if (!token) return res.json({ active: false });

  try {
    const issuer = env.APP_BASE_URL.replace(/\/$/, '');
    const decoded = jwt.verify(token, env.JWT_PUBLIC_KEY, {
      algorithms: ['RS256'],
      issuer,
    }) as any;
    if (expectedResource && decoded.aud !== expectedResource) {
      return res.json({ active: false });
    }
    const tokenRes = await query(
      `SELECT t.revoked_at AS token_revoked_at, g.revoked_at AS grant_revoked_at
       FROM oauth_access_tokens t
       JOIN oauth_agent_grants g ON g.id = t.grant_id
       WHERE t.jti = $1 LIMIT 1`,
      [decoded.jti]
    );
    if (tokenRes.rows.length === 0) return res.json({ active: false });
    const row = tokenRes.rows[0];
    if (row.token_revoked_at || row.grant_revoked_at) return res.json({ active: false });
    return res.json({
      active: true,
      sub: decoded.sub,
      aud: decoded.aud,
      azp: decoded.azp,
      grant_id: decoded.grant_id,
      scope: decoded.scope,
      exp: decoded.exp,
      jti: decoded.jti,
      kid: computeKeyId(env.JWT_PUBLIC_KEY),
    });
  } catch {
    return res.json({ active: false });
  }
});

export default router;
