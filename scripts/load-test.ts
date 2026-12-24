import http from 'node:http';
import crypto from 'node:crypto';
import os from 'node:os';
import { performance } from 'node:perf_hooks';

const pair = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
process.env.NODE_ENV = 'production';
process.env.LOG_LEVEL = 'silent';
process.env.DATABASE_URL = 'postgres://dummy:dummy@localhost:5432/dummy';
process.env.GOOGLE_CLIENT_ID = 'dummy';
process.env.GOOGLE_CLIENT_SECRET = 'dummy';
process.env.GOOGLE_REDIRECT_URI = 'https://example.com/cb';
process.env.GITHUB_CLIENT_ID = 'dummy';
process.env.GITHUB_CLIENT_SECRET = 'dummy';
process.env.GITHUB_REDIRECT_URI = 'https://example.com/cb';
process.env.TURNSTILE_SITE_KEY = 'dummy';
process.env.TURNSTILE_SECRET_KEY = 'dummy';
process.env.RESEND_API_KEY = 're_dummy_12345';
process.env.JWT_PRIVATE_KEY = pair.privateKey;
process.env.JWT_PUBLIC_KEY = pair.publicKey;
process.env.REDIS_URL = 'redis://127.0.0.1:6379';
process.env.APP_BASE_URL = 'https://amygdala-api-37nt.onrender.com';

interface EndpointResult {
  path: string;
  requests: number;
  concurrency: number;
  durationMs: number;
  rps: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  errors: number;
  errorRatePct: number;
}

function percentile(sorted: number[], p: number): number {
  if (!sorted.length) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return Number(sorted[idx].toFixed(2));
}

async function benchEndpoint(baseUrl: string, path: string, totalRequests: number, concurrency: number): Promise<EndpointResult> {
  const latencies: number[] = [];
  let errors = 0;
  let nextIdx = 0;
  const start = performance.now();

  const worker = async () => {
    while (true) {
      const i = nextIdx++;
      if (i >= totalRequests) break;
      const t0 = performance.now();
      try {
        // Simulate distinct client IPs so global per-IP rate limit (100/15m) doesn't distort throughput
        const octet3 = Math.floor(i / 250) % 255;
        const octet4 = (i % 250) + 1;
        const res = await fetch(`${baseUrl}${path}`, {
          headers: { 'x-forwarded-for': `198.51.${octet3}.${octet4}` },
        });
        await res.arrayBuffer();
        if (res.status >= 400) errors++;
      } catch {
        errors++;
      }
      latencies.push(performance.now() - t0);
    }
  };

  await Promise.all(Array.from({ length: concurrency }, () => worker()));
  const durationMs = performance.now() - start;
  latencies.sort((a, b) => a - b);

  return {
    path,
    requests: totalRequests,
    concurrency,
    durationMs: Number(durationMs.toFixed(1)),
    rps: Number(((totalRequests / durationMs) * 1000).toFixed(1)),
    p50Ms: percentile(latencies, 50),
    p95Ms: percentile(latencies, 95),
    p99Ms: percentile(latencies, 99),
    errors,
    errorRatePct: Number(((errors / totalRequests) * 100).toFixed(2)),
  };
}

async function main() {
  const targetUrl = process.env.TARGET_URL?.replace(/\/$/, '');
  let baseUrl = targetUrl || '';
  let server: http.Server | null = null;
  let mode = 'remote';

  if (!targetUrl) {
    mode = 'local-express-with-in-memory-redis-shim';
    const { redis } = await import('../src/services/redis.service');
    // Swallow background connection errors when benchmarking without a local Redis daemon
    redis.on('error', () => {});
    const counts = new Map<string, number>();
    (redis as any).call = async (cmd: string, ...args: string[]) => {
      const upper = String(cmd).toUpperCase();
      if (upper === 'SCRIPT') return 'sha-mock';
      if (upper === 'EVALSHA' || upper === 'EVAL') {
        const key = String(args[2] || 'k');
        const next = (counts.get(key) || 0) + 1;
        counts.set(key, next);
        return [next, 900_000];
      }
      if (upper === 'INCR') {
        const key = String(args[0]);
        const next = (counts.get(key) || 0) + 1;
        counts.set(key, next);
        return next;
      }
      if (upper === 'PEXPIRE' || upper === 'EXPIRE') return 1;
      if (upper === 'DECR') {
        const key = String(args[0]);
        const next = Math.max(0, (counts.get(key) || 1) - 1);
        counts.set(key, next);
        return next;
      }
      if (upper === 'DEL') {
        counts.delete(String(args[0]));
        return 1;
      }
      return 'OK';
    };
    (redis as any).disconnect();

    const { default: app } = await import('../src/app');
    server = http.createServer(app);
    await new Promise<void>((resolve) => server!.listen(0, '127.0.0.1', resolve));
    const addr = server.address() as any;
    baseUrl = `http://127.0.0.1:${addr.port}`;
  }

  // Warmup
  for (const ep of ['/health', '/config', '/.well-known/jwks.json', '/.well-known/oauth-authorization-server']) {
    await fetch(`${baseUrl}${ep}`);
  }

  const endpoints = [
    '/health',
    '/config',
    '/.well-known/jwks.json',
    '/.well-known/oauth-authorization-server',
  ];

  const requests = Number(process.env.LOAD_REQUESTS || 500);
  const concurrency = Number(process.env.LOAD_CONCURRENCY || 25);

  const results: EndpointResult[] = [];
  for (const ep of endpoints) {
    results.push(await benchEndpoint(baseUrl, ep, requests, concurrency));
  }

  console.log(JSON.stringify({
    timestamp: new Date().toISOString(),
    mode,
    node: process.version,
    platform: `${os.platform()} ${os.arch()}`,
    cpus: os.cpus().length,
    cpuModel: os.cpus()[0]?.model || 'unknown',
    results,
  }, null, 2));

  if (server) server.close();
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
