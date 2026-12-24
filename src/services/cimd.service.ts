import dns from 'node:dns/promises';
import net from 'node:net';
import http from 'node:http';
import https from 'node:https';
import type { ResolvedOAuthClient } from './oauth21.service';

export const CIMD_MAX_BYTES = 64 * 1024; // 64 KiB max metadata document size
export const CIMD_TIMEOUT_MS = 5_000;

export function isBlockedIp(rawIp: string): boolean {
  const ip = String(rawIp || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!ip) return true;

  // Unwrap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1)
  if (ip.startsWith('::ffff:')) {
    const v4 = ip.slice(7);
    if (net.isIPv4(v4)) return isBlockedIp(v4);
  }

  const ver = net.isIP(ip);
  if (ver === 4) {
    const parts = ip.split('.').map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true; // unspecified, RFC1918, loopback
    if (a === 169 && b === 254) return true; // link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
    if (a === 192 && b === 168) return true; // RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  if (ver === 6) {
    if (ip === '::' || ip === '::1') return true; // unspecified / loopback
    if (ip.startsWith('fc') || ip.startsWith('fd')) return true; // ULA fc00::/7
    if (ip.startsWith('fe8') || ip.startsWith('fe9') || ip.startsWith('fea') || ip.startsWith('feb')) return true; // link-local fe80::/10
    if (ip.startsWith('ff')) return true; // multicast
    return false;
  }

  return true;
}

export function validateCimdUrl(clientId: string): URL {
  let parsed: URL;
  try {
    parsed = new URL(clientId);
  } catch {
    throw new Error('CIMD client_id must be a valid HTTPS URL');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('CIMD client_id must use HTTPS');
  }
  if (parsed.username || parsed.password) {
    throw new Error('CIMD client_id must not contain embedded credentials');
  }
  if (!parsed.pathname || parsed.pathname === '/') {
    throw new Error('CIMD client_id URL must include a non-root path component');
  }
  if (parsed.hash) {
    throw new Error('CIMD client_id must not contain a fragment');
  }
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) {
    throw new Error('CIMD localhost/local hostnames are forbidden');
  }
  if (net.isIP(host)) {
    throw new Error('CIMD IP literal hosts are forbidden');
  }
  return parsed;
}

export interface FetchCimdOptions {
  /** Internal unit-test hook to hit a local ephemeral HTTP stub while still validating `clientId` */
  allowTestUrl?: string;
  skipDnsCheck?: boolean;
}

async function readResponseWithLimit(targetUrl: URL, maxBytes: number, timeoutMs: number): Promise<string> {
  const client = targetUrl.protocol === 'https:' ? https : http;
  return new Promise<string>((resolve, reject) => {
    const req = client.request(
      targetUrl,
      {
        method: 'GET',
        timeout: timeoutMs,
        headers: {
          Accept: 'application/json',
          'User-Agent': 'Amygdala-OAuth-CIMD/1.0',
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        // Strictly reject ALL redirects (prevents redirect-based SSRF bypass)
        if (status >= 300 && status < 400) {
          res.resume();
          reject(new Error(`CIMD redirects are forbidden (received HTTP ${status})`));
          return;
        }
        if (status !== 200) {
          res.resume();
          reject(new Error(`CIMD metadata fetch failed with HTTP ${status}`));
          return;
        }

        const contentLength = Number(res.headers['content-length'] || 0);
        if (Number.isFinite(contentLength) && contentLength > maxBytes) {
          res.resume();
          reject(new Error(`CIMD response exceeds maximum size limit of ${maxBytes} bytes`));
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;
        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.length;
          if (totalBytes > maxBytes) {
            req.destroy();
            reject(new Error(`CIMD response exceeds maximum size limit of ${maxBytes} bytes`));
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        res.on('error', reject);
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error(`CIMD fetch timed out after ${timeoutMs}ms`));
    });
    req.on('error', reject);
    req.end();
  });
}

export async function fetchCimdDocument(
  clientId: string,
  opts: FetchCimdOptions = {}
): Promise<ResolvedOAuthClient> {
  const validated = validateCimdUrl(clientId);

  if (!opts.skipDnsCheck) {
    const records = await dns.lookup(validated.hostname, { all: true });
    if (!records.length) {
      throw new Error('CIMD hostname did not resolve');
    }
    for (const rec of records) {
      if (isBlockedIp(rec.address)) {
        throw new Error(`CIMD hostname resolved to a forbidden IP address (${rec.address})`);
      }
    }
  }

  const fetchTarget = opts.allowTestUrl ? new URL(opts.allowTestUrl) : validated;
  const rawBody = await readResponseWithLimit(fetchTarget, CIMD_MAX_BYTES, CIMD_TIMEOUT_MS);

  let doc: any;
  try {
    doc = JSON.parse(rawBody);
  } catch {
    throw new Error('CIMD document is not valid JSON');
  }

  if (!doc || typeof doc !== 'object') {
    throw new Error('CIMD document must be a JSON object');
  }
  if (doc.client_id !== clientId) {
    throw new Error('CIMD document client_id mismatch: must match the document URL exactly');
  }
  if (typeof doc.client_name !== 'string' || !doc.client_name.trim()) {
    throw new Error('CIMD document must include a non-empty client_name');
  }
  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) {
    throw new Error('CIMD document must include at least one redirect_uri');
  }
  const redirectUris = doc.redirect_uris.filter((u: any) => typeof u === 'string' && /^https?:\/\//.test(u));
  if (redirectUris.length === 0) {
    throw new Error('CIMD document contains no valid redirect_uris');
  }

  const allowedScopes = typeof doc.scope === 'string'
    ? doc.scope.split(/\s+/).map((s: string) => s.trim()).filter(Boolean)
    : [];

  return {
    clientId: doc.client_id,
    clientName: doc.client_name.trim().slice(0, 120),
    redirectUris,
    allowedScopes,
    source: 'cimd',
  };
}
