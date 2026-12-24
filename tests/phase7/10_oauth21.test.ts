import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

test('Phase 7.10: migration 019 creates OAuth 2.1 and agent grant tables', () => {
  assert.ok(fs.existsSync('src/db/migrations/019_phase7_oauth21_mcp.sql'), 'Missing migration 019');
  const sql = fs.readFileSync('src/db/migrations/019_phase7_oauth21_mcp.sql', 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS oauth_clients/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS oauth_agent_grants/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS oauth_authorization_codes/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS oauth_access_tokens/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS oauth_refresh_tokens/i);
});

test('Phase 7.10: PKCE S256 verifier matches challenge and rejects wrong verifier', async () => {
  const oauthSvc = await import('../../src/services/oauth21.service');
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  assert.equal(oauthSvc.verifyPkceS256(verifier, challenge), true);
  assert.equal(oauthSvc.verifyPkceS256(verifier + 'x', challenge), false);
  assert.equal(oauthSvc.verifyPkceS256('short', challenge), false);
});

test('Phase 7.10: metadata advertises PKCE S256, RFC 9207 iss, CIMD, and revocation endpoint', async () => {
  const oauthSvc = await import('../../src/services/oauth21.service');
  const meta = oauthSvc.buildAuthorizationServerMetadata('https://amygdala.example.com');
  assert.equal(meta.issuer, 'https://amygdala.example.com');
  assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
  assert.equal(meta.authorization_response_iss_parameter_supported, true);
  assert.equal(meta.client_id_metadata_document_supported, true);
  assert.equal(meta.authorization_endpoint, 'https://amygdala.example.com/oauth/authorize');
  assert.equal(meta.token_endpoint, 'https://amygdala.example.com/oauth/token');
  assert.equal(meta.revocation_endpoint, 'https://amygdala.example.com/oauth/revoke');
  assert.equal(meta.introspection_endpoint, 'https://amygdala.example.com/oauth/introspect');
});

test('Phase 7.10: app.ts exposes /.well-known/oauth-authorization-server and /oauth routes', () => {
  const appSrc = fs.readFileSync('src/app.ts', 'utf8');
  assert.match(appSrc, /\.well-known\/oauth-authorization-server/);
  assert.match(appSrc, /['"]\/oauth['"]/);
});
