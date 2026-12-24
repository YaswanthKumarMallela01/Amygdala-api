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

test('Phase 6.8 behaviour: passkey challenges are project-scoped and strictly single-use under concurrency (real Postgres)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const {
    createRegistrationChallengeOptions,
    consumeChallengeAtomically,
    createPasskeyHandoffCode,
    consumePasskeyHandoffCode,
  } = await import('../../src/services/passkey.service');
  await runMigrations();

  const pA = (await query("INSERT INTO api_clients (name, api_key_hash, allowed_origins) VALUES ('Proj A', $1, ARRAY['https://a.example']) RETURNING id", [crypto.randomUUID()])).rows[0].id;
  const pB = (await query("INSERT INTO api_clients (name, api_key_hash, allowed_origins) VALUES ('Proj B', $1, ARRAY['https://b.example']) RETURNING id", [crypto.randomUUID()])).rows[0].id;
  const uId = (await query("INSERT INTO users (email, name, email_verified, client_id) VALUES ($1, 'P', true, $2) RETURNING id", [`pk-${crypto.randomUUID()}@example.com`, pA])).rows[0].id;

  try {
    const reg = await createRegistrationChallengeOptions({ userId: uId, userEmail: 'p@example.com', clientId: pA, projectName: 'Proj A' });

    // Cross-project consumption MUST fail
    const wrongProj = await consumeChallengeAtomically({ challengeId: reg.challengeId, purpose: 'register', clientId: pB, userId: uId });
    assert.equal(wrongProj, null, 'Challenge from Project A must NOT be consumable under Project B');

    // 6 concurrent valid consumptions -> EXACTLY 1 succeeds
    const race = await Promise.all(
      Array.from({ length: 6 }, () => consumeChallengeAtomically({ challengeId: reg.challengeId, purpose: 'register', clientId: pA, userId: uId }))
    );
    assert.equal(race.filter(Boolean).length, 1, 'Passkey challenge must be consumed at most once');

    // Handoff code: cross-project rejected, concurrent valid exchange succeeds EXACTLY ONCE
    const handoff = await createPasskeyHandoffCode(uId, pA);
    assert.equal(await consumePasskeyHandoffCode(handoff.code, pB), null);
    const codeRace = await Promise.all(
      Array.from({ length: 6 }, () => consumePasskeyHandoffCode(handoff.code, pA))
    );
    assert.equal(codeRace.filter(Boolean).length, 1, 'Passkey handoff code must be exchanged at most once');
  } finally {
    await query('DELETE FROM users WHERE id = $1', [uId]);
    await query('DELETE FROM api_clients WHERE id IN ($1, $2)', [pA, pB]);
  }
});
