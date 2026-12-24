import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

test('Phase 5.7: migration 017 creates append-only security_audit_logs with UPDATE/DELETE trigger', () => {
  assert.ok(fs.existsSync('src/db/migrations/017_phase5_audit_log.sql'), 'Missing migration 017');
  const sql = fs.readFileSync('src/db/migrations/017_phase5_audit_log.sql', 'utf8');
  assert.match(sql, /CREATE TABLE IF NOT EXISTS security_audit_logs/i);
  assert.match(sql, /BEFORE\s+UPDATE\s+OR\s+DELETE/i);
  assert.match(sql, /RAISE\s+EXCEPTION/i);
});

test('Phase 5.7: app.ts mounts request-id middleware and /ready readiness check for Postgres and Redis', () => {
  const appSrc = fs.readFileSync('src/app.ts', 'utf8');
  assert.match(appSrc, /requestIdMiddleware|request-id/);
  assert.match(appSrc, /['"]\/ready['"]/);
  assert.match(appSrc, /SELECT 1/);
  assert.match(appSrc, /ping/i);
});

test('Phase 5.7: index.ts implements graceful shutdown on SIGTERM and SIGINT', () => {
  const indexSrc = fs.readFileSync('src/index.ts', 'utf8');
  assert.match(indexSrc, /SIGTERM/);
  assert.match(indexSrc, /SIGINT/);
  assert.match(indexSrc, /server\.close/);
  assert.match(indexSrc, /pool\.end/);
  assert.match(indexSrc, /redis\.quit/);
});

test('Phase 5.7: audit.service.ts redacts sensitive metadata keys before persisting', async () => {
  const mod = await import('../../src/services/audit.service');
  const clean = mod.sanitizeAuditMetadata({
    event: 'login_ok',
    password: 'super-secret-password',
    token: 'eyJhbGciOi...',
    otp: '123456',
    apiKey: 'amy_live_xyz',
    recoveryCode: 'AAAA-BBBB-CCCC',
    mfa_secret: 'JBSWY3DPEHPK3PXP',
    nested: { authorization: 'Bearer abc', safe: 'ok' },
  });
  assert.equal(clean.event, 'login_ok');
  assert.equal(clean.password, '[REDACTED]');
  assert.equal(clean.token, '[REDACTED]');
  assert.equal(clean.otp, '[REDACTED]');
  assert.equal(clean.apiKey, '[REDACTED]');
  assert.equal(clean.recoveryCode, '[REDACTED]');
  assert.equal(clean.mfa_secret, '[REDACTED]');
  assert.equal((clean.nested as any).authorization, '[REDACTED]');
  assert.equal((clean.nested as any).safe, 'ok');
});
