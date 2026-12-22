-- Migration 011: Pending signups with Email OTP verification for first-time account creation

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
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_pending_signups_email_active
  ON pending_signups (LOWER(email), verified, expires_at);

ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS require_signup_otp BOOLEAN NOT NULL DEFAULT false;
