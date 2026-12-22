-- Migration 008: User blocking (per-tenant & global), blocked email registry, and session revocation linking

ALTER TABLE users ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_reason TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS tokens_revoked_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS blocked_emails (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL,
  client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
  scope TEXT NOT NULL DEFAULT 'tenant' CHECK (scope IN ('tenant', 'global')),
  reason TEXT,
  blocked_by UUID REFERENCES users(id) ON DELETE SET NULL,
  blocked_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_blocked_emails_unique
  ON blocked_emails (LOWER(email), COALESCE(client_id, '00000000-0000-0000-0000-000000000000'), scope);

CREATE INDEX IF NOT EXISTS idx_blocked_emails_email ON blocked_emails (LOWER(email));
CREATE INDEX IF NOT EXISTS idx_users_is_blocked ON users (client_id, is_blocked);

ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS family_id UUID;
CREATE INDEX IF NOT EXISTS idx_tenant_sessions_family ON tenant_login_sessions (family_id);
CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens (family_id);
