import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';

test('Phase 7.11: CIMD blocks non-HTTPS, missing path, credentials, and private/loopback/link-local IPs', async () => {
  const cimd = await import('../../src/services/cimd.service');

  // IP blocking checks
  assert.equal(cimd.isBlockedIp('127.0.0.1'), true);
  assert.equal(cimd.isBlockedIp('10.0.0.5'), true);
  assert.equal(cimd.isBlockedIp('172.16.4.1'), true);
  assert.equal(cimd.isBlockedIp('192.168.1.10'), true);
  assert.equal(cimd.isBlockedIp('169.254.169.254'), true);
  assert.equal(cimd.isBlockedIp('0.0.0.0'), true);
  assert.equal(cimd.isBlockedIp('::1'), true);
  assert.equal(cimd.isBlockedIp('fc00::1'), true);
  assert.equal(cimd.isBlockedIp('fe80::1'), true);
  assert.equal(cimd.isBlockedIp('::ffff:127.0.0.1'), true);
  assert.equal(cimd.isBlockedIp('93.184.216.34'), false);

  // URL validation checks
  assert.throws(() => cimd.validateCimdUrl('http://agent.example.com/client.json'), /HTTPS/i);
  assert.throws(() => cimd.validateCimdUrl('https://agent.example.com'), /path/i);
  assert.throws(() => cimd.validateCimdUrl('https://agent.example.com/'), /path/i);
  assert.throws(() => cimd.validateCimdUrl('https://user:pass@agent.example.com/client.json'), /credentials/i);
  assert.throws(() => cimd.validateCimdUrl('https://127.0.0.1/client.json'), /IP/i);
  assert.throws(() => cimd.validateCimdUrl('https://[::1]/client.json'), /IP/i);
  assert.throws(() => cimd.validateCimdUrl('https://localhost/client.json'), /localhost/i);

  const ok = cimd.validateCimdUrl('https://agent.example.com/.well-known/mcp-client.json');
  assert.equal(ok.hostname, 'agent.example.com');
});

test('Phase 7.11: CIMD rejects redirects, oversized responses, and mismatched client_id', async () => {
  const cimd = await import('../../src/services/cimd.service');

  // Verify redirect rejection with an injected fetch helper (no real internet required)
  const server = http.createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { Location: 'https://evil.example.com/meta.json' });
      res.end();
      return;
    }
    if (req.url === '/huge') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('x'.repeat(100 * 1024));
      return;
    }
    if (req.url === '/mismatch') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        client_id: 'https://other.example.com/meta.json',
        client_name: 'Spoofed',
        redirect_uris: ['https://other.example.com/cb'],
      }));
      return;
    }
    if (req.url === '/valid') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        client_id: 'https://agent.example.com/valid',
        client_name: 'Trusted Agent',
        redirect_uris: ['https://agent.example.com/callback'],
      }));
      return;
    }
    res.writeHead(404); res.end();
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address() as any;
  const localBase = `http://127.0.0.1:${addr.port}`;

  try {
    // Redirect must be rejected
    await assert.rejects(
      () => cimd.fetchCimdDocument('https://agent.example.com/redirect', {
        allowTestUrl: `${localBase}/redirect`,
        skipDnsCheck: true,
      }),
      /redirect/i
    );

    // Oversized body (> 64 KiB) must be rejected
    await assert.rejects(
      () => cimd.fetchCimdDocument('https://agent.example.com/huge', {
        allowTestUrl: `${localBase}/huge`,
        skipDnsCheck: true,
      }),
      /size|limit|large/i
    );

    // Mismatched client_id inside JSON must be rejected
    await assert.rejects(
      () => cimd.fetchCimdDocument('https://agent.example.com/mismatch', {
        allowTestUrl: `${localBase}/mismatch`,
        skipDnsCheck: true,
      }),
      /mismatch/i
    );

    // Valid document succeeds
    const valid = await cimd.fetchCimdDocument('https://agent.example.com/valid', {
      allowTestUrl: `${localBase}/valid`,
      skipDnsCheck: true,
    });
    assert.equal(valid.clientId, 'https://agent.example.com/valid');
    assert.equal(valid.clientName, 'Trusted Agent');
    assert.deepEqual(valid.redirectUris, ['https://agent.example.com/callback']);
  } finally {
    server.close();
  }
});
