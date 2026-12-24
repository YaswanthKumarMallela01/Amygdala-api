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

test('Phase 2: concurrent rotateRefreshToken calls allow EXACTLY ONE winner and revoke family on replay (real Postgres + Redis)', async () => {
  const { query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  const { createRefreshToken, rotateRefreshToken } = await import('../../src/services/token.service');
  await runMigrations();

  const email = `refresh-race-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, name, email_verified) VALUES ($1, $2, true) RETURNING id',
    [email, 'Race Tester']
  );
  const userId = uRes.rows[0].id;

  try {
    const initial = await createRefreshToken(userId, 'test-agent', 60);

    // Fire 8 concurrent refreshes using the EXACT SAME refresh token
    const outcomes = await Promise.allSettled(
      Array.from({ length: 8 }, () => rotateRefreshToken(initial.rawToken))
    );

    const winners = outcomes.filter((o) => o.status === 'fulfilled') as PromiseFulfilledResult<any>[];
    const losers = outcomes.filter((o) => o.status === 'rejected') as PromiseRejectedResult[];

    assert.equal(winners.length, 1, `Expected EXACTLY 1 winning refresh rotation, got ${winners.length}`);
    assert.equal(losers.length, 7, `Expected 7 rejected concurrent refreshes, got ${losers.length}`);
    assert.ok(losers.every((l) => /reuse/i.test(String(l.reason?.message || l.reason))));

    // Because reuse was detected by the losing concurrent call, the winning replacement token is also revoked!
    await assert.rejects(() => rotateRefreshToken(winners[0].value.rawToken), /reuse|invalid/i);
  } finally {
    await query('DELETE FROM users WHERE id = $1', [userId]);
  }
});

test('Phase 2: consumeOAuthState is strictly atomic single-use (real Redis)', async () => {
  const { storeOAuthState, consumeOAuthState } = await import('../../src/services/redis.service');
  const state = `st-${crypto.randomUUID()}`;
  await storeOAuthState(state, { codeVerifier: 'ver-123', clientId: null, redirectUri: null }, 60);

  const results = await Promise.all(
    Array.from({ length: 6 }, () => consumeOAuthState(state))
  );
  const hits = results.filter((r) => r !== null);
  assert.equal(hits.length, 1, `Expected EXACTLY 1 OAuth state consumption, got ${hits.length}`);
});
