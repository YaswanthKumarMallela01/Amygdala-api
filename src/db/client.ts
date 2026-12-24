import { Pool, type PoolClient } from 'pg';
import type { ConnectionOptions } from 'node:tls';
import { env } from '../config/env';

export type DatabaseSslConfig = false | ConnectionOptions;

export function resolveDatabaseSslConfig(
  connectionString: string,
  overrides: { DATABASE_SSL_MODE?: string; DATABASE_SSL_CA?: string } = {}
): DatabaseSslConfig {
  const mode = (overrides.DATABASE_SSL_MODE || '').trim().toLowerCase();
  if (mode === 'disable') {
    return false;
  }
  if (mode === 'require-no-verify') {
    return { rejectUnauthorized: false };
  }

  // Respect explicit sslmode=disable in DATABASE_URL for local/disposable test instances
  try {
    const parsed = new URL(connectionString);
    if (parsed.searchParams.get('sslmode') === 'disable') {
      return false;
    }
  } catch {
    // Non-URL DSN; fall through to verified TLS
  }

  const ca = overrides.DATABASE_SSL_CA?.trim()
    ? overrides.DATABASE_SSL_CA.replace(/\\n/g, '\n')
    : undefined;

  return ca ? { rejectUnauthorized: true, ca } : { rejectUnauthorized: true };
}

export const pool = new Pool({
  connectionString: env.DATABASE_URL,
  ssl: resolveDatabaseSslConfig(env.DATABASE_URL, {
    DATABASE_SSL_MODE: env.DATABASE_SSL_MODE || process.env.DATABASE_SSL_MODE,
    DATABASE_SSL_CA: env.DATABASE_SSL_CA || process.env.DATABASE_SSL_CA,
  }),
});

export function query(text: string, params?: any[]) {
  return pool.query(text, params);
}

/**
 * Runs a callback inside a real single-connection PostgreSQL transaction
 * (BEGIN -> fn(client) -> COMMIT, or ROLLBACK on any thrown error).
 */
export async function withTransaction<T>(fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Preserve original error
    }
    throw err;
  } finally {
    client.release();
  }
}
