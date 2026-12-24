# Load Test Results (Phase 8.14)

## Test Setup

- **Timestamp:** `2026-12-24T07:18:55.043Z`
- **Harness:** `scripts/load-test.ts` (`npx tsx scripts/load-test.ts`)
- **Mode:** `local-express-with-in-memory-redis-shim` (exercises the full Express middleware stack — Helmet CSP/HSTS, `requestIdMiddleware`, `pino-http` logging/redaction, `express-rate-limit` via `RedisStore`, route handlers, and live RSA JWK export — without external WAN/DB latency)
- **Runtime:** Node `v20.20.1`
- **Host Hardware:** `win32 x64`, 16 logical CPUs — `12th Gen Intel(R) Core(TM) i5-12500H`
- **Load Profile:** 500 requests per endpoint at **concurrency 25**, distinct `X-Forwarded-For` client IPs (so the per-IP 100 req / 15 min limiter does not distort raw handler throughput)
- **Total Requests:** 2,000 HTTP requests across 4 stateless/discovery endpoints

## Results

| Endpoint | Requests | Concurrency | Duration (ms) | RPS | p50 (ms) | p95 (ms) | p99 (ms) | Errors | Error Rate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `GET /health` | 500 | 25 | 480.5 | 1040.6 | 21.22 | 43.36 | 55.31 | 0 | 0.00% |
| `GET /config` | 500 | 25 | 376.1 | 1329.4 | 18.46 | 22.29 | 23.65 | 0 | 0.00% |
| `GET /.well-known/jwks.json` | 500 | 25 | 585.6 | 853.8 | 28.99 | 31.94 | 32.57 | 0 | 0.00% |
| `GET /.well-known/oauth-authorization-server` | 500 | 25 | 269.8 | 1852.9 | 13.07 | 15.97 | 16.79 | 0 | 0.00% |

## Observations

1. **JWKS CPU Cost:** `/.well-known/jwks.json` is the heaviest tested route (853.8 RPS, p50 28.99 ms) because `getJWKS()` parses the PEM and computes the RFC 7638 thumbprint `kid` on every call. Caching the computed JWKS JSON in memory per keyring snapshot is a straightforward future optimization if traffic grows.
2. **Error Rate:** **0.00%** across all 2,000 requests.
3. **Production Caveat:** These figures measure local application CPU/HTTP overhead without Render network hops, TLS termination, Upstash Redis RTT, or Postgres query time. Re-run against a live staging environment before sizing production instances:

```bash
TARGET_URL="https://amygdala-api-37nt.onrender.com" LOAD_REQUESTS=100 LOAD_CONCURRENCY=10 npx tsx scripts/load-test.ts
```

> Avoid running high-volume benchmarks against production free-tier endpoints without raising the global rate limit or using staging credentials.
