import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import crypto from 'node:crypto';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DATABASE_URL = 'postgres://dummy:dummy@localhost:5432/dummy';
process.env.GOOGLE_CLIENT_ID = 'dummy';
process.env.GOOGLE_CLIENT_SECRET = 'dummy';
process.env.GOOGLE_REDIRECT_URI = 'https://example.com/cb';
process.env.GITHUB_CLIENT_ID = 'dummy';
process.env.GITHUB_CLIENT_SECRET = 'dummy';
process.env.GITHUB_REDIRECT_URI = 'https://example.com/cb';
process.env.TURNSTILE_SITE_KEY = 'dummy';
process.env.TURNSTILE_SECRET_KEY = 'dummy';
process.env.RESEND_API_KEY = 're_dummy_12345';
process.env.JWT_PRIVATE_KEY = pair.privateKey;
process.env.JWT_PUBLIC_KEY = pair.publicKey;
process.env.REDIS_URL = 'redis://localhost:6379';
process.env.APP_BASE_URL = 'https://amygdala-api-37nt.onrender.com';

test('Phase 5.3: migration 015 creates pending secret, recovery codes, replay step, and consumed jti tables', () => {
  assert.ok(fs.existsSync('src/db/migrations/015_phase5_mfa_hardening.sql'), 'Missing migration 015');
  const sql = fs.readFileSync('src/db/migrations/015_phase5_mfa_hardening.sql', 'utf8');
  assert.match(sql, /mfa_pending_secret/);
  assert.match(sql, /mfa_last_verified_step/);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS mfa_recovery_codes/i);
  assert.match(sql, /CREATE TABLE IF NOT EXISTS consumed_challenge_jtis/i);
});

test('Phase 5.3: recovery codes are CSPRNG, formatted, normalized, and SHA-256 hashed', async () => {
  const mfaSvc = await import('../../src/services/mfa-crypto.service');
  const batch = mfaSvc.generateRecoveryCodes(10);
  assert.equal(batch.plaintext.length, 10);
  assert.equal(batch.hashes.length, 10);
  assert.equal(new Set(batch.plaintext).size, 10, 'Recovery codes must be unique');
  for (let i = 0; i < 10; i++) {
    assert.match(batch.plaintext[i], /^[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/);
    assert.equal(mfaSvc.hashRecoveryCode(batch.plaintext[i]), batch.hashes[i]);
    // Lowercase / no dashes normalizes to identical hash
    assert.equal(mfaSvc.hashRecoveryCode(batch.plaintext[i].toLowerCase().replace(/-/g, '')), batch.hashes[i]);
    assert.notEqual(batch.hashes[i], batch.plaintext[i]);
  }
});

test('Phase 5.3: enroll.ts keeps secret pending until verified and requires recent re-auth to replace/disable', () => {
  const enrollSrc = fs.readFileSync('src/routes/v1/auth/mfa/enroll.ts', 'utf8');
  assert.match(enrollSrc, /mfa_pending_secret/, 'enroll must store secret in mfa_pending_secret, not overwrite mfa_secret');
  assert.doesNotMatch(enrollSrc, /UPDATE users SET mfa_secret = \$1/, 'enroll must NOT overwrite active mfa_secret before verification');
  assert.match(enrollSrc, /REAUTH_REQUIRED/, 'replace/disable must enforce recent re-authentication');
});
