import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.DATABASE_URL = process.env.TEST_DATABASE_URL || 'postgres://postgres@127.0.0.1:5432/amygdala_test';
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

test('Phase 2: OAuth account linking refuses unverified provider emails when account already exists (real Postgres)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { resolveOrCreateOAuthUser } = await import('../../src/services/oauth/account-link.service');
  await runMigrations();

  const email = `oauth-unverified-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, name, email_verified) VALUES ($1, $2, true) RETURNING id',
    [email, 'Victim User']
  );
  const victimId = uRes.rows[0].id;

  try {
    // Unverified email from provider MUST NOT link into existing victim account
    const unverifiedRes = await resolveOrCreateOAuthUser({
      provider: 'github',
      providerUserId: `gh-${crypto.randomUUID()}`,
      email,
      emailVerified: false,
      name: 'Attacker',
      clientId: null,
    });
    assert.equal(unverifiedRes.ok, false);
    assert.equal(unverifiedRes.code, 'OAUTH_EMAIL_UNVERIFIED');

    // Verify no oauth_identities row was created
    const idCheck = await query('SELECT id FROM oauth_identities WHERE user_id = $1', [victimId]);
    assert.equal(idCheck.rows.length, 0);

    // Verified email from provider links cleanly in a DB transaction
    const verifiedProviderId = `gg-${crypto.randomUUID()}`;
    const verifiedRes = await resolveOrCreateOAuthUser({
      provider: 'google',
      providerUserId: verifiedProviderId,
      email,
      emailVerified: true,
      name: 'Victim User',
      clientId: null,
    });
    assert.equal(verifiedRes.ok, true);
    if (verifiedRes.ok) {
      assert.equal(verifiedRes.userId, victimId);
      const idCheck2 = await query(
        'SELECT provider FROM oauth_identities WHERE user_id = $1 AND provider = $2 AND provider_user_id = $3',
        [victimId, 'google', verifiedProviderId]
      );
      assert.equal(idCheck2.rows.length, 1);
    }
  } finally {
    await query('DELETE FROM users WHERE id = $1', [victimId]);
  }
});

test('Phase 2: OAuth login enforces MFA challenge when user has mfa_secret and project requires MFA (real Postgres)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { shouldRequireMfaForUser } = await import('../../src/services/oauth/account-link.service');
  await runMigrations();

  const email = `oauth-mfa-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, name, email_verified, mfa_secret) VALUES ($1, $2, true, $3) RETURNING id',
    [email, 'MFA User', 'enc:v1:dummy']
  );
  const userId = uRes.rows[0].id;

  // Create two projects: one with require_mfa=true, one with require_mfa=false
  const pOn = await query(
    `INSERT INTO api_clients (name, api_key_hash, allowed_origins, require_mfa)
     VALUES ('MFA On', $1, ARRAY['https://on.example.com'], true) RETURNING id`,
    [crypto.randomUUID()]
  );
  const pOff = await query(
    `INSERT INTO api_clients (name, api_key_hash, allowed_origins, require_mfa)
     VALUES ('MFA Off', $1, ARRAY['https://off.example.com'], false) RETURNING id`,
    [crypto.randomUUID()]
  );

  try {
    assert.equal(await shouldRequireMfaForUser(userId, null), true);
    assert.equal(await shouldRequireMfaForUser(userId, pOn.rows[0].id), true);
    assert.equal(await shouldRequireMfaForUser(userId, pOff.rows[0].id), false);
  } finally {
    await query('DELETE FROM users WHERE id = $1', [userId]);
    await query('DELETE FROM api_clients WHERE id IN ($1, $2)', [pOn.rows[0].id, pOff.rows[0].id]);
  }
});

test('Phase 2: Google ID token parser validates iss, aud, exp, and email_verified claims', async () => {
  const { parseAndValidateGoogleIdToken } = await import('../../src/services/oauth/google.service');
  const makeJwt = (payload: Record<string, any>) =>
    `eyJhbGciOiJSUzI1NiJ9.${Buffer.from(JSON.stringify(payload)).toString('base64url')}.sig`;
  const now = Math.floor(Date.now() / 1000);

  const valid = parseAndValidateGoogleIdToken(
    makeJwt({ iss: 'https://accounts.google.com', aud: 'dummy', exp: now + 600, sub: 'g1', email: 'u@example.com', email_verified: true, name: 'U' }),
    'dummy',
    now
  );
  assert.equal(valid.emailVerified, true);

  assert.throws(() => parseAndValidateGoogleIdToken(makeJwt({ iss: 'https://evil.example', aud: 'dummy', exp: now + 600, sub: 'g1', email: 'u@example.com' }), 'dummy', now), /issuer/i);
  assert.throws(() => parseAndValidateGoogleIdToken(makeJwt({ iss: 'https://accounts.google.com', aud: 'other-client', exp: now + 600, sub: 'g1', email: 'u@example.com' }), 'dummy', now), /audience/i);
  assert.throws(() => parseAndValidateGoogleIdToken(makeJwt({ iss: 'https://accounts.google.com', aud: 'dummy', exp: now - 10, sub: 'g1', email: 'u@example.com' }), 'dummy', now), /expired/i);
  assert.equal(
    parseAndValidateGoogleIdToken(makeJwt({ iss: 'accounts.google.com', aud: 'dummy', exp: now + 600, sub: 'g1', email: 'u@example.com', email_verified: false }), 'dummy', now).emailVerified,
    false
  );
});
