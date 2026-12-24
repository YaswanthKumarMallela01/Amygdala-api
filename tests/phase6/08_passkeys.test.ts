import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('Phase 6.8: hosted cross-domain passkey architecture doc explains rpId domain binding', () => {
  assert.ok(fs.existsSync('docs/PASSKEYS_HOSTED_FLOW.md'), 'Missing docs/PASSKEYS_HOSTED_FLOW.md');
  const doc = fs.readFileSync('docs/PASSKEYS_HOSTED_FLOW.md', 'utf8');
  assert.match(doc, /rpId|Relying Party/i);
  assert.match(doc, /\/passkey/);
  assert.match(doc, /client_id|per[- ]project/i);
  assert.match(doc, /postMessage|redirect/i);
});

test('Phase 6.8: migration 018 creates project-scoped WebAuthn tables with expiring single-use challenges', () => {
  assert.ok(fs.existsSync('src/db/migrations/018_phase6_passkeys.sql'), 'Missing migration 018');
  const sql = fs.readFileSync('src/db/migrations/018_phase6_passkeys.sql', 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS webauthn_credentials/i);
  assert.match(sql, /client_id\s+UUID/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS webauthn_challenges/i);
  assert.match(sql, /used_at\s+TIMESTAMPTZ/i);
  assert.match(sql, /expires_at\s+TIMESTAMPTZ/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS webauthn_auth_codes/i);
});

test('Phase 6.8: passkey service uses @simplewebauthn/server with atomic single-use challenge consumption', () => {
  assert.ok(fs.existsSync('src/services/passkey.service.ts'), 'Missing passkey.service.ts');
  const src = fs.readFileSync('src/services/passkey.service.ts', 'utf8');
  assert.match(src, /@simplewebauthn\/server/);
  assert.match(src, /used_at\s+IS\s+NULL[\s\S]*?expires_at\s*>\s*now\(\)[\s\S]*?RETURNING/i);
  assert.match(src, /client_id/);
});

test('Phase 6.8: passkey routes and hosted /passkey ceremony page are mounted', () => {
  const routesSrc = fs.readFileSync('src/routes/v1/auth/index.ts', 'utf8');
  assert.match(routesSrc, /passkey/i);
  const appSrc = fs.readFileSync('src/app.ts', 'utf8');
  assert.match(appSrc, /['"]\/passkey['"]/);
  assert.match(appSrc, /['"]\/amygdala-passkey\.js['"]/);
});
