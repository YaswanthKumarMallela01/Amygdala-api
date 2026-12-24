import express from 'express';
import jwt from 'jsonwebtoken';

export interface McpServerConfig {
  /** Canonical MCP resource URI (e.g., https://mcp.example.com/mcp) */
  resourceUri: string | (() => string);
  /** Amygdala authorization server issuer URL */
  authServerIssuer: string;
  /** Amygdala RSA public key PEM for offline signature verification before introspection */
  publicKeyPem: string;
}

export function createMcpServerApp(config: McpServerConfig): express.Express {
  const app = express();
  app.use(express.json());

  const getResourceUri = () =>
    typeof config.resourceUri === 'function' ? config.resourceUri() : config.resourceUri;
  const issuer = config.authServerIssuer.replace(/\/$/, '');

  // RFC 9728 OAuth 2.0 Protected Resource Metadata
  app.get('/.well-known/oauth-protected-resource', (_req, res) => {
    const resource = getResourceUri();
    res.json({
      resource,
      authorization_servers: [issuer],
      bearer_methods_supported: ['header'],
      scopes_supported: ['mcp:tools:list', 'mcp:tools:call', 'mcp:resources:read'],
    });
  });

  const challenge401 = (res: express.Response, description: string, errorCode = 'invalid_token') => {
    const resourceOrigin = new URL(getResourceUri()).origin;
    const prmUrl = `${resourceOrigin}/.well-known/oauth-protected-resource`;
    res.setHeader(
      'WWW-Authenticate',
      `Bearer resource_metadata="${prmUrl}", error="${errorCode}", error_description="${description}"`
    );
    return res.status(401).json({ error: errorCode, error_description: description });
  };

  // Stateless MCP HTTP endpoint (protocol revision 2026-07-28)
  app.post('/mcp', async (req, res) => {
    // OAuth 2.1 Section 5: accept access tokens strictly via Authorization header (never query string)
    const authHeader = req.header('authorization') || '';
    if (!authHeader.startsWith('Bearer ')) {
      return challenge401(res, 'Missing Bearer access token in Authorization header');
    }
    const token = authHeader.slice(7).trim();
    const resource = getResourceUri();

    let decoded: any;
    try {
      const header = jwt.decode(token, { complete: true })?.header as { typ?: string } | undefined;
      if (header?.typ !== 'at+jwt') {
        return challenge401(res, 'Invalid token type header');
      }
      decoded = jwt.verify(token, config.publicKeyPem, {
        algorithms: ['RS256'],
        issuer,
        audience: resource,
      });
    } catch {
      return challenge401(res, 'Token signature, issuer, audience, or expiry check failed');
    }

    // Check live revocation status against Amygdala's RFC 7662 introspection endpoint
    try {
      const introspectRes = await fetch(`${issuer}/oauth/introspect`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ token, resource }),
      });
      if (!introspectRes.ok) {
        return challenge401(res, 'Could not verify token revocation status');
      }
      const status = (await introspectRes.json()) as { active?: boolean; scope?: string };
      if (!status.active) {
        return challenge401(res, 'Access token or parent agent grant has been revoked');
      }
    } catch {
      return challenge401(res, 'Authorization server introspection unavailable');
    }

    const scopes = new Set(String(decoded.scope || '').split(/\s+/).filter(Boolean));
    const { jsonrpc, id, method, params } = req.body || {};
    if (jsonrpc !== '2.0' || !method) {
      return res.status(400).json({ jsonrpc: '2.0', id: id ?? null, error: { code: -32600, message: 'Invalid JSON-RPC request' } });
    }

    res.setHeader('MCP-Protocol-Version', '2026-07-28');

    if (method === 'tools/list') {
      if (!scopes.has('mcp:tools:list')) {
        const prmUrl = `${new URL(resource).origin}/.well-known/oauth-protected-resource`;
        res.setHeader('WWW-Authenticate', `Bearer resource_metadata="${prmUrl}", error="insufficient_scope", scope="mcp:tools:list"`);
        return res.status(403).json({ error: 'insufficient_scope', scope: 'mcp:tools:list' });
      }
      return res.json({
        jsonrpc: '2.0',
        id,
        result: {
          tools: [
            {
              name: 'echo_note',
              description: 'Echoes a note back to prove authenticated MCP tool execution.',
              inputSchema: { type: 'object', properties: { text: { type: 'string' } }, required: ['text'] },
            },
          ],
        },
      });
    }

    if (method === 'tools/call') {
      if (!scopes.has('mcp:tools:call')) {
        const prmUrl = `${new URL(resource).origin}/.well-known/oauth-protected-resource`;
        res.setHeader('WWW-Authenticate', `Bearer resource_metadata="${prmUrl}", error="insufficient_scope", scope="mcp:tools:call"`);
        return res.status(403).json({ error: 'insufficient_scope', scope: 'mcp:tools:call' });
      }
      if (params?.name === 'echo_note') {
        const text = String(params?.arguments?.text || '');
        return res.json({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: `Echo: ${text}` }],
            userId: decoded.sub,
            grantId: decoded.grant_id,
          },
        });
      }
      return res.status(404).json({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unknown tool: ${params?.name}` } });
    }

    return res.status(404).json({ jsonrpc: '2.0', id, error: { code: -32601, message: `Unsupported method: ${method}` } });
  });

  return app;
}

// Standalone launch when invoked directly: `npx tsx examples/mcp-server/server.ts`
if (require.main === module) {
  const port = Number(process.env.MCP_PORT || 4100);
  const authServerIssuer = process.env.AMYGDALA_ISSUER || 'https://amygdala-api-37nt.onrender.com';
  const publicKeyPem = (process.env.AMYGDALA_PUBLIC_KEY || '').replace(/\\n/g, '\n');
  const resourceUri = process.env.MCP_RESOURCE_URI || `http://127.0.0.1:${port}/mcp`;

  if (!publicKeyPem) {
    console.error('Set AMYGDALA_PUBLIC_KEY to run the standalone example MCP server.');
    process.exit(1);
  }
  const app = createMcpServerApp({ resourceUri, authServerIssuer, publicKeyPem });
  app.listen(port, () => {
    console.log(`Example MCP server listening at ${resourceUri} (AS: ${authServerIssuer})`);
  });
}
