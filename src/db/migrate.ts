import fs from 'fs';
import path from 'path';
import { pool } from './client';
import { logger } from '../utils/logger';

export async function runMigrations() {
  let migrationsDir = path.join(__dirname, 'migrations');
  if (!fs.existsSync(migrationsDir)) {
    const fallbackDir = path.join(process.cwd(), 'src', 'db', 'migrations');
    if (fs.existsSync(fallbackDir)) {
      migrationsDir = fallbackDir;
    } else {
      logger.info({ checked: [migrationsDir, fallbackDir] }, 'Migrations directory not found, skipping.');
      return;
    }
  }

  const files = fs.readdirSync(migrationsDir)
    .filter(f => f.endsWith('.sql'))
    .sort();

  logger.info({ migrationsDir, count: files.length }, `Found ${files.length} migration files.`);

  for (const file of files) {
    const filePath = path.join(migrationsDir, file);
    const sql = fs.readFileSync(filePath, 'utf-8');

    logger.info(`Executing migration: ${file}`);
    try {
      await pool.query(sql);
      logger.info(`Successfully executed ${file}`);
    } catch (err) {
      logger.error({ err, file }, `Migration ${file} failed; continuing with remaining migrations`);
    }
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
