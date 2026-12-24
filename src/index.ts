import app from './app';
import { env } from './config/env';
import { logger } from './utils/logger';
import { runMigrations } from './db/migrate';
import { pool } from './db/client';
import { redis } from './services/redis.service';

const SHUTDOWN_TIMEOUT_MS = 10_000;

async function startServer() {
  try {
    logger.info('Running database migrations...');
    await runMigrations();
  } catch (err) {
    logger.error({ err }, 'Warning: Database migration failed on startup');
  }

  const server = app.listen(env.PORT, () => {
    logger.info(`Amygdala API running on port ${env.PORT}`);
  });

  let shuttingDown = false;
  const shutdown = (signal: string) => {
    if (shuttingDown) return;
    shuttingDown = true;
    logger.info({ signal }, 'Graceful shutdown initiated');

    const forceTimer = setTimeout(() => {
      logger.error({ signal }, 'Forced shutdown after timeout');
      process.exit(1);
    }, SHUTDOWN_TIMEOUT_MS);
    forceTimer.unref?.();

    server.close(async (closeErr) => {
      if (closeErr) {
        logger.error({ err: closeErr }, 'Error closing HTTP server');
      }
      try {
        await pool.end();
        logger.info('Postgres pool closed');
      } catch (err) {
        logger.error({ err }, 'Error closing Postgres pool');
      }
      try {
        await redis.quit();
        logger.info('Redis client closed');
      } catch (err) {
        logger.error({ err }, 'Error closing Redis client');
      }
      clearTimeout(forceTimer);
      process.exit(closeErr ? 1 : 0);
    });
  };

  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

startServer();
