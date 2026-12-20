-- Migration 006: Project workspace metadata on api_clients
-- Adds optional description and environment type (production / staging / development)

ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS description TEXT;
ALTER TABLE api_clients ADD COLUMN IF NOT EXISTS environment TEXT NOT NULL DEFAULT 'production';

DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_constraint WHERE conname = 'api_clients_environment_check'
  ) THEN
    ALTER TABLE api_clients
      ADD CONSTRAINT api_clients_environment_check
      CHECK (environment IN ('production', 'staging', 'development'));
  END IF;
END $$;
