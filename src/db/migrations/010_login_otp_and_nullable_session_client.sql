-- Migration 010: Server-side Email OTP login verification and nullable tenant_login_sessions.client_id for platform logins

CREATE TABLE IF NOT EXISTS login_otp_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used BOOLEAN NOT NULL DEFAULT false,
  expires_at TIMESTAMPTZ NOT NULL,
  last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_login_otp_user_active
  ON login_otp_codes (user_id, used, expires_at);

ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_login_otp BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE tenant_login_sessions ALTER COLUMN client_id DROP NOT NULL;
