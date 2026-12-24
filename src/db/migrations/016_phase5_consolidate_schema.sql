-- Phase 5.6: Consolidate all schema DDL previously run inside request paths.
-- Migrations are the single source of truth for schema changes; no CREATE/ALTER TABLE in runtime code.

-- Ensure past_users table and custom_data column exist
CREATE TABLE IF NOT EXISTS past_users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  original_user_id UUID NOT NULL,
  client_id UUID REFERENCES api_clients(id) ON DELETE SET NULL,
  email TEXT NOT NULL,
  name TEXT,
  email_verified BOOLEAN NOT NULL DEFAULT false,
  had_mfa BOOLEAN NOT NULL DEFAULT false,
  oauth_providers TEXT[] NOT NULL DEFAULT '{}',
  original_created_at TIMESTAMPTZ,
  deleted_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  deletion_reason TEXT NOT NULL DEFAULT 'user_requested',
  deleted_from_origin TEXT,
  custom_data JSONB NOT NULL DEFAULT '{}'::jsonb
);
ALTER TABLE past_users ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Ensure pending_signups table and columns exist
CREATE TABLE IF NOT EXISTS pending_signups (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL,
  name TEXT,
  password_hash TEXT NOT NULL,
  client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  verified BOOLEAN NOT NULL DEFAULT false,
  expires_at TIMESTAMPTZ NOT NULL,
  last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  custom_data JSONB NOT NULL DEFAULT '{}'::jsonb
);
ALTER TABLE pending_signups ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Ensure login_otp_codes table exists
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

-- Ensure project_otp_challenges table exists
CREATE TABLE IF NOT EXISTS project_otp_challenges (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  purpose TEXT NOT NULL DEFAULT 'verification',
  code_hash TEXT NOT NULL,
  attempts INTEGER NOT NULL DEFAULT 0,
  used BOOLEAN NOT NULL DEFAULT false,
  expires_at TIMESTAMPTZ NOT NULL,
  last_sent_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Ensure blocked_emails table and unique index exist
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

-- Ensure tenant_login_sessions table and all columns exist
CREATE TABLE IF NOT EXISTS tenant_login_sessions (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  client_id UUID REFERENCES api_clients(id) ON DELETE CASCADE,
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_email TEXT NOT NULL,
  user_name TEXT,
  ip_address TEXT,
  device_info TEXT,
  logged_in_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_active_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  status TEXT NOT NULL DEFAULT 'active',
  family_id UUID,
  expires_at TIMESTAMPTZ,
  revoke_reason TEXT
);
ALTER TABLE tenant_login_sessions ALTER COLUMN client_id DROP NOT NULL;
ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS family_id UUID;
ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
ALTER TABLE tenant_login_sessions ADD COLUMN IF NOT EXISTS revoke_reason TEXT;

-- Ensure users blocking & custom data columns exist
ALTER TABLE users ADD COLUMN IF NOT EXISTS is_blocked BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS blocked_reason TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS tokens_revoked_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}'::jsonb;

-- Ensure api_clients policy & custom_fields columns exist
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS session_ttl_minutes INTEGER NOT NULL DEFAULT 2880;
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_login_otp BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_signup_otp BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_mfa BOOLEAN NOT NULL DEFAULT true;
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS custom_fields JSONB NOT NULL DEFAULT '[]'::jsonb;
