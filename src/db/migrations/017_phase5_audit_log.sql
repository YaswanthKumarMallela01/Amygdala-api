-- Phase 5.7: Append-only security audit log
CREATE TABLE IF NOT EXISTS security_audit_logs (
  id BIGSERIAL PRIMARY KEY,
  request_id TEXT,
  event_type TEXT NOT NULL,
  actor_user_id UUID,
  target_user_id UUID,
  client_id UUID,
  ip_address TEXT,
  user_agent TEXT,
  outcome TEXT NOT NULL DEFAULT 'success' CHECK (outcome IN ('success', 'failure', 'blocked')),
  metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_security_audit_logs_created_at
  ON security_audit_logs (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_logs_client_id
  ON security_audit_logs (client_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_logs_actor_user_id
  ON security_audit_logs (actor_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_logs_event_type
  ON security_audit_logs (event_type, created_at DESC);

CREATE OR REPLACE FUNCTION prevent_security_audit_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'security_audit_logs is append-only: % is forbidden', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_security_audit_logs_immutable ON security_audit_logs;
CREATE TRIGGER trg_security_audit_logs_immutable
  BEFORE UPDATE OR DELETE ON security_audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION prevent_security_audit_mutation();
