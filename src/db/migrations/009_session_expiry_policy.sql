-- Migration 009: Per-project configurable session expiry (minutes to days) and absolute expires_at on sessions

ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS session_ttl_minutes INTEGER NOT NULL DEFAULT 2880;
ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

UPDATE tenant_login_sessions
SET expires_at = logged_in_at + INTERVAL '2 days'
WHERE expires_at IS NULL;

CREATE INDEX IF NOT EXISTS idx_tenant_sessions_expires
  ON tenant_login_sessions (client_id, status, expires_at);
