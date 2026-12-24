import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgres://postgres:amygdala_test@127.0.0.1:5432/amygdala_test';
process.env.DATABASE_SSL_MODE = 'disable';
process.env.REDIS_URL = process.env.TEST_REDIS_URL || 'redis://127.0.0.1:6379';
process.env.GOOGLE_CLIENT_ID = 'dummy';
process.env.GOOGLE_CLIENT_SECRET = 'dummy';
process.env.GOOGLE_REDIRECT_URI = 'https://amygdala.test/v1/auth/oauth/google/callback';
process.env.GITHUB_CLIENT_ID = 'dummy';
process.env.GITHUB_CLIENT_SECRET = 'dummy';
process.env.GITHUB_REDIRECT_URI = 'https://amygdala.test/v1/auth/oauth/github/callback';
process.env.TURNSTILE_SITE_KEY = 'dummy';
process.env.TURNSTILE_SECRET_KEY = 'dummy';
process.env.RESEND_API_KEY = 're_dummy_12345';
process.env.JWT_PRIVATE_KEY = pair.privateKey;
process.env.JWT_PUBLIC_KEY = pair.publicKey;
process.env.APP_BASE_URL = 'https://amygdala.test';

test('Phase 5.5 behaviour: concurrent valid OTP submits succeed EXACTLY ONCE and invalid submits cap at 5 (real Postgres)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { hashToken } = await import('../../src/utils/crypto');
  const { verifyLoginOtp, verifyPendingSignupOtp, verifyProjectOtp, OTP_MAX_ATTEMPTS } = await import('../../src/services/otp.service');
  await runMigrations();

  const email = `otp-race-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, name, email_verified) VALUES ($1, $2, true) RETURNING id',
    [email, 'OTP Race']
  );
  const userId = uRes.rows[0].id;
  const code = '424242';
  const codeHash = hashToken(code);

  try {
    // 1. Login OTP: 8 concurrent VALID submits -> EXACTLY 1 succeeds
    const loginChal = (
      await query(
        `INSERT INTO login_otp_codes (user_id, client_id, code_hash, expires_at)
         VALUES ($1, NULL, $2, now() + interval '5 minutes') RETURNING id`,
        [userId, codeHash]
      )
    ).rows[0].id;
    const loginValid = await Promise.all(
      Array.from({ length: 8 }, () => verifyLoginOtp({ challengeId: loginChal, userId, code }))
    );
    assert.equal(loginValid.filter((r) => r.ok).length, 1, 'Parallel valid login OTP must succeed once');

    // 2. Login OTP: 10 concurrent INVALID submits -> attempts capped at OTP_MAX_ATTEMPTS (5)
    const loginChal2 = (
      await query(
        `INSERT INTO login_otp_codes (user_id, client_id, code_hash, expires_at)
         VALUES ($1, NULL, $2, now() + interval '5 minutes') RETURNING id`,
        [userId, codeHash]
      )
    ).rows[0].id;
    const loginBad = await Promise.all(
      Array.from({ length: 10 }, () => verifyLoginOtp({ challengeId: loginChal2, userId, code: '000000' }))
    );
    assert.ok(loginBad.every((r) => !r.ok));
    const attemptsRow = await query('SELECT attempts FROM login_otp_codes WHERE id = $1', [loginChal2]);
    assert.equal(Number(attemptsRow.rows[0].attempts), OTP_MAX_ATTEMPTS, 'Attempts MUST NOT exceed OTP_MAX_ATTEMPTS under race');

    // 3. Pending signup OTP: 8 concurrent VALID submits -> EXACTLY 1 succeeds
    const signupChal = (
      await query(
        `INSERT INTO pending_signups (email, name, password_hash, client_id, code_hash, expires_at)
         VALUES ($1, 'S', 'hash', NULL, $2, now() + interval '5 minutes') RETURNING id`,
        [`s-${email}`, codeHash]
      )
    ).rows[0].id;
    const signupValid = await Promise.all(
      Array.from({ length: 8 }, () => verifyPendingSignupOtp({ pendingId: signupChal, code }))
    );
    assert.equal(signupValid.filter((r) => r.ok).length, 1, 'Parallel valid signup OTP must succeed once');

    // 4. Project OTP: 8 concurrent VALID submits -> EXACTLY 1 succeeds
    const projChal = (
      await query(
        `INSERT INTO project_otp_challenges (client_id, email, purpose, code_hash, expires_at)
         VALUES (NULL, $1, 'confirm', $2, now() + interval '5 minutes') RETURNING id`,
        [email, codeHash]
      )
    ).rows[0].id;
    const projValid = await Promise.all(
      Array.from({ length: 8 }, () => verifyProjectOtp({ challengeId: projChal, clientId: null, code }))
    );
    assert.equal(projValid.filter((r) => r.ok).length, 1, 'Parallel valid project OTP must succeed once');
  } finally {
    await query('DELETE FROM project_otp_challenges WHERE email = $1', [email]);
    await query('DELETE FROM pending_signups WHERE email = $1', [`s-${email}`]);
    await query('DELETE FROM users WHERE id = $1', [userId]);
  }
});
