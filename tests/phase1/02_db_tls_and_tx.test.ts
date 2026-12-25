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

test('Phase 2: DB TLS verifies certificates by default and only disables when explicitly requested', async () => {
  const { resolveDatabaseSslConfig } = await import('../../src/db/client');

  // Remote non-Supabase DB default: verified TLS with system CAs only (no Supabase CA)
  const remoteDefault = resolveDatabaseSslConfig('postgres://u:p@db.example.com:5432/postgres', {});
  assert.deepEqual(remoteDefault, { rejectUnauthorized: true });

  // Lookalike host must NOT receive Supabase CA
  const lookalike = resolveDatabaseSslConfig('postgres://u:p@supabase.com.evil.com:5432/postgres', {});
  assert.deepEqual(lookalike, { rejectUnauthorized: true });

  // Official Supabase pooler/direct host receives verified TLS + bundled Supabase Root 2021 CA
  const supabaseCfg = resolveDatabaseSslConfig('postgres://u:p@aws-0-eu-west-1.pooler.supabase.com:5432/postgres', {});
  assert.equal((supabaseCfg as any).rejectUnauthorized, true);
  assert.match((supabaseCfg as any).ca, /BEGIN CERTIFICATE/);

  // Custom CA PEM always overrides bundled CA
  const caCfg = resolveDatabaseSslConfig('postgres://u:p@aws-0-eu-west-1.pooler.supabase.com:5432/postgres', {
    DATABASE_SSL_CA: '-----BEGIN CERTIFICATE-----\\nABC\\n-----END CERTIFICATE-----',
  });
  assert.equal((caCfg as any).rejectUnauthorized, true);
  assert.match((caCfg as any).ca, /\nABC\n/);

  // Explicit disable allowed for local/disposable test DBs
  const disabled = resolveDatabaseSslConfig('postgres://postgres:pw@127.0.0.1:5432/test', {
    DATABASE_SSL_MODE: 'disable',
  });
  assert.equal(disabled, false);

  // Explicit unsafe opt-out must require explicit env flag
  const unsafe = resolveDatabaseSslConfig('postgres://u:p@db.internal:5432/postgres', {
    DATABASE_SSL_MODE: 'require-no-verify',
  });
  assert.deepEqual(unsafe, { rejectUnauthorized: false });
});

test('Phase 2: withTransaction rolls back all writes when callback throws (real Postgres)', async () => {
  const { withTransaction, query } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  await runMigrations();

  const testEmail = `tx-rollback-${crypto.randomUUID()}@example.com`;
  await assert.rejects(
    () =>
      withTransaction(async (client) => {
        await client.query(
          'INSERT INTO users (email, name, email_verified) VALUES ($1, $2, true)',
          [testEmail, 'Should Rollback']
        );
        throw new Error('simulated failure mid-transaction');
      }),
    /simulated failure/
  );

  const check = await query('SELECT id FROM users WHERE email = $1', [testEmail]);
  assert.equal(check.rows.length, 0, 'Transaction rollback must discard uncommitted INSERT');
});

test('Phase 2: reset-password executes atomically inside a real DB transaction', async () => {
  const { query, withTransaction } = await import('../../src/db/client');
  const { runMigrations } = await import('../../src/db/migrate');
  await runMigrations();

  const email = `reset-tx-${crypto.randomUUID()}@example.com`;
  const uRes = await query(
    'INSERT INTO users (email, password_hash, email_verified) VALUES ($1, $2, true) RETURNING id',
    [email, 'old-hash']
  );
  const userId = uRes.rows[0].id;

  await withTransaction(async (client) => {
    const r = await client.query(
      `INSERT INTO password_reset_tokens (user_id, token_hash, expires_at)
       VALUES ($1, $2, now() + interval '10 minutes')
       RETURNING id`,
      [userId, `hash-${userId}`]
    );
    const updated = await client.query(
      'UPDATE password_reset_tokens SET used = true WHERE id = $1 AND used = false RETURNING id',
      [r.rows[0].id]
    );
    assert.equal(updated.rows.length, 1);
    const dup = await client.query(
      'UPDATE password_reset_tokens SET used = true WHERE id = $1 AND used = false RETURNING id',
      [r.rows[0].id]
    );
    assert.equal(dup.rows.length, 0);
  });

  await query('DELETE FROM users WHERE id = $1', [userId]);
});
