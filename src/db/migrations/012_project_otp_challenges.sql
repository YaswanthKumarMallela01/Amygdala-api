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

CREATE INDEX IF NOT EXISTS idx_project_otp_client_email
  ON project_otp_challenges (client_id, LOWER(email), used);
