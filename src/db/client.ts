import fs from 'node:fs';
import path from 'node:path';
import { Pool, type PoolClient } from 'pg';
import type { ConnectionOptions } from 'node:tls';
import { env } from '../config/env';

export type DatabaseSslConfig = false | ConnectionOptions;

function loadBundledSupabaseCa(): string | undefined {
  const candidates = [
    path.join(__dirname, 'certs', 'supabase-prod-ca-2021.crt'),
    path.join(process.cwd(), 'src', 'db', 'certs', 'supabase-prod-ca-2021.crt'),
    path.join(process.cwd(), 'dist', 'db', 'certs', 'supabase-prod-ca-2021.crt'),
  ];
  for (const file of candidates) {
    if (fs.existsSync(file)) {
      return fs.readFileSync(file, 'utf8');
    }
  }
  return undefined;
}

function isSupabaseHost(connectionString: string): boolean {
  try {
    const host = new URL(connectionString).hostname.toLowerCase();
    return host.endsWith('.supabase.com') || host.endsWith('.supabase.co');
  } catch {
    return false;
  }
}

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

  // Explicit custom CA always wins
  const customCa = overrides.DATABASE_SSL_CA?.trim()
    ? overrides.DATABASE_SSL_CA.replace(/\\n/g, '\n')
    : undefined;
  if (customCa) {
    return { rejectUnauthorized: true, ca: customCa };
  }

  // For Supabase hosts, verify strictly against Supabase's official Root 2021 CA
  // (which is not part of Node's default system CA bundle).
  if (isSupabaseHost(connectionString)) {
    const supabaseCa = loadBundledSupabaseCa();
    if (supabaseCa) {
      return { rejectUnauthorized: true, ca: supabaseCa };
    }
  }

  return { rejectUnauthorized: true };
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
