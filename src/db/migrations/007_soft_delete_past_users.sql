-- Migration 007: Soft-delete archive table for deleted accounts ("Past Users")
-- Ensures user emails and audit metadata are retained inside Amygdala when an account
-- is permanently deleted from a client application.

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
  deleted_from_origin TEXT
);

CREATE INDEX IF NOT EXISTS idx_past_users_client_id ON past_users(client_id);
CREATE INDEX IF NOT EXISTS idx_past_users_email ON past_users(email);
CREATE INDEX IF NOT EXISTS idx_past_users_deleted_at ON past_users(deleted_at DESC);
