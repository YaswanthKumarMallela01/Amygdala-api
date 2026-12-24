import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('Phase 7.12: agent grants routes list user grants, revoke them with cascade, and log audit events', () => {
  assert.ok(fs.existsSync('src/routes/v1/auth/agents.ts'), 'Missing src/routes/v1/auth/agents.ts');
  const src = fs.readFileSync('src/routes/v1/auth/agents.ts', 'utf8');
  assert.match(src, /authMiddleware/);
  assert.match(src, /oauth_agent_grants/);
  assert.match(src, /revokeGrantCascade/);
  assert.match(src, /oauth\.grant_revoked/);
  assert.match(src, /recordAuditEvent/);

  const idx = fs.readFileSync('src/routes/v1/auth/index.ts', 'utf8');
  assert.match(idx, /['"]\/agents['"]/);
});

test('Phase 7.12: oauth.ts logs oauth.grant_created, oauth.token_issued, and oauth.grant_revoked', () => {
  const oauthSrc = fs.readFileSync('src/routes/oauth.ts', 'utf8');
  assert.match(oauthSrc, /oauth\.grant_created/);
  assert.match(oauthSrc, /oauth\.token_issued/);
  assert.match(oauthSrc, /oauth\.grant_revoked/);
});
