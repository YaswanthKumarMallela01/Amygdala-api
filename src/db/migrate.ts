import fs from 'fs';
import path from 'path';
import { pool, withTransaction } from './client';
import { logger } from '../utils/logger';

export async function runMigrations() {
  let migrationsDir = path.join(__dirname, 'migrations');
  if (!fs.existsSync(migrationsDir)) {
    const fallbackDir = path.join(process.cwd(), 'src', 'db', 'migrations');
    if (fs.existsSync(fallbackDir)) {
      migrationsDir = fallbackDir;
    } else {
      throw new Error(`Migrations directory not found (checked ${migrationsDir} and ${fallbackDir})`);
    }
  }

  await pool.query(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      filename TEXT PRIMARY KEY,
      applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
    )
  `);

  const appliedRes = await pool.query('SELECT filename FROM schema_migrations');
  const applied = new Set<string>(appliedRes.rows.map((r: any) => String(r.filename)));

  const files = fs.readdirSync(migrationsDir)
    .filter((f) => f.endsWith('.sql'))
    .sort();

  logger.info({ migrationsDir, total: files.length, alreadyApplied: applied.size }, 'Checking database migrations');

  for (const file of files) {
    if (applied.has(file)) continue;
    const filePath = path.join(migrationsDir, file);
    const sql = fs.readFileSync(filePath, 'utf-8');

    logger.info({ file }, `Applying migration: ${file}`);
    await withTransaction(async (client) => {
      await client.query(sql);
      await client.query('INSERT INTO schema_migrations (filename) VALUES ($1)', [file]);
    });
    logger.info({ file }, `Applied migration: ${file}`);
  }

  logger.info('Migration sweep completed.');
}

if (require.main === module) {
  runMigrations()
    .then(async () => {
      await pool.end();
      process.exit(0);
    })
    .catch(async (err) => {
      logger.error({ err }, 'Migration failed');
      await pool.end();
      process.exit(1);
    });
}
