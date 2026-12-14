-- WARDEN Enterprise AI Security Platform — PostgreSQL 16+ Schema Parity DDL
-- Matches SQLite migrations v1..v3 in server/db.ts for horizontal HA deployments.

CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auth_users (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  username TEXT UNIQUE NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer', 'analyst', 'admin')),
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS api_keys (
  key_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  prefix TEXT NOT NULL,
  salt TEXT NOT NULL,
  key_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  scopes_json JSONB NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ,
  revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_pg_api_keys_prefix ON api_keys(prefix);

CREATE TABLE IF NOT EXISTS signing_keys (
  key_id TEXT PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('active', 'retired', 'revoked')),
  public_key_der_hex TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  rotated_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  project_id TEXT NOT NULL DEFAULT 'default',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  file_name TEXT NOT NULL,
  sha256 CHAR(64) NOT NULL,
  format TEXT NOT NULL,
  size_bytes BIGINT NOT NULL,
  verdict TEXT NOT NULL,
  policy_verdict TEXT NOT NULL,
  findings_count INTEGER NOT NULL,
  payload_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pg_scans_tenant_created ON scans(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS jobs (
  job_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  state TEXT NOT NULL CHECK (state IN ('queued', 'running', 'cancelling', 'done', 'failed', 'timed_out', 'poisoned')),
  lane TEXT NOT NULL DEFAULT 'normal' CHECK (lane IN ('urgent', 'normal', 'bulk')),
  priority INTEGER NOT NULL DEFAULT 200,
  estimated_bytes BIGINT NOT NULL DEFAULT 0,
  idempotency_key TEXT,
  worker_id TEXT,
  lease_expires_at BIGINT,
  heartbeat_at BIGINT,
  payload_json JSONB NOT NULL,
  checkpoint_json JSONB,
  result_json JSONB,
  error_message TEXT,
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  timeout_ms INTEGER NOT NULL DEFAULT 60000,
  next_run_at BIGINT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  started_at TIMESTAMPTZ,
  completed_at TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_pg_jobs_tenant_idem
  ON jobs(tenant_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_pg_jobs_state_prio_next ON jobs(state, priority DESC, next_run_at ASC);
CREATE INDEX IF NOT EXISTS idx_pg_jobs_lease ON jobs(state, lease_expires_at) WHERE state = 'running';

CREATE TABLE IF NOT EXISTS osv_cache (
  cache_key TEXT PRIMARY KEY,
  ecosystem TEXT NOT NULL,
  package_name TEXT NOT NULL,
  version TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  fetched_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  ttl_seconds INTEGER NOT NULL DEFAULT 86400
);
CREATE INDEX IF NOT EXISTS idx_pg_osv_cache_fetched ON osv_cache(fetched_at DESC);

-- Relational evidence-store parity (migration 5).
CREATE TABLE IF NOT EXISTS evidence_scans (
  scan_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  scanned_at TIMESTAMPTZ NOT NULL,
  model_ref TEXT NOT NULL,
  revision TEXT,
  verdict TEXT NOT NULL,
  policy_verdict TEXT NOT NULL,
  report_json JSONB NOT NULL,
  evidence_record_id TEXT,
  PRIMARY KEY (tenant_id, scan_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_scans_tenant_time ON evidence_scans(tenant_id, scanned_at DESC);
CREATE TABLE IF NOT EXISTS evidence_artifacts (
  artifact_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  path TEXT NOT NULL,
  size_bytes BIGINT NOT NULL,
  sha256 TEXT NOT NULL,
  format TEXT NOT NULL,
  disposition TEXT NOT NULL,
  coverage_class TEXT NOT NULL,
  bytes_inspected BIGINT NOT NULL,
  skip_reason TEXT,
  artifact_json JSONB NOT NULL,
  UNIQUE (tenant_id, scan_id, path)
);
CREATE INDEX IF NOT EXISTS idx_evidence_artifacts_scan ON evidence_artifacts(tenant_id, scan_id, path);
CREATE TABLE IF NOT EXISTS evidence_coverage_gaps (
  gap_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  artifact_path TEXT NOT NULL,
  analyzer TEXT NOT NULL,
  reason TEXT NOT NULL,
  support_tier TEXT NOT NULL,
  remediation TEXT NOT NULL,
  gap_json JSONB NOT NULL,
  PRIMARY KEY (tenant_id, scan_id, gap_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_coverage_gaps_scan ON evidence_coverage_gaps(tenant_id, scan_id);
CREATE TABLE IF NOT EXISTS evidence_tool_runs (
  tool_run_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  tool TEXT NOT NULL,
  version TEXT,
  status TEXT NOT NULL,
  duration_ms DOUBLE PRECISION NOT NULL,
  raw_output_ref TEXT,
  output_json JSONB NOT NULL,
  UNIQUE (tenant_id, scan_id, tool)
);
CREATE INDEX IF NOT EXISTS idx_evidence_tool_runs_scan ON evidence_tool_runs(tenant_id, scan_id);
CREATE TABLE IF NOT EXISTS evidence_findings (
  finding_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  artifact_id TEXT,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  rule TEXT,
  title TEXT NOT NULL,
  agreeing_tools_json JSONB NOT NULL,
  evidence_json JSONB NOT NULL,
  lifecycle_status TEXT NOT NULL,
  finding_json JSONB NOT NULL,
  UNIQUE (tenant_id, scan_id, fingerprint)
);
CREATE INDEX IF NOT EXISTS idx_evidence_findings_scan ON evidence_findings(tenant_id, scan_id, severity);
CREATE INDEX IF NOT EXISTS idx_evidence_findings_fingerprint ON evidence_findings(tenant_id, fingerprint);
CREATE TABLE IF NOT EXISTS evidence_policy_decisions (
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  policy_name TEXT NOT NULL,
  policy_version TEXT NOT NULL,
  verdict TEXT NOT NULL,
  reasons_json JSONB NOT NULL,
  decision_json JSONB NOT NULL,
  PRIMARY KEY (tenant_id, scan_id)
);
CREATE TABLE IF NOT EXISTS evidence_components (
  component_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  name TEXT NOT NULL,
  version TEXT,
  purl TEXT,
  license JSONB,
  component_json JSONB NOT NULL,
  UNIQUE (tenant_id, scan_id, component_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_components_purl ON evidence_components(tenant_id, purl);
CREATE TABLE IF NOT EXISTS evidence_vulnerabilities (
  vulnerability_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  component_id TEXT,
  advisory_id TEXT NOT NULL,
  source TEXT,
  severity TEXT,
  data_freshness TEXT NOT NULL,
  vulnerability_json JSONB NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_evidence_vulnerabilities_scan ON evidence_vulnerabilities(tenant_id, scan_id);
CREATE TABLE IF NOT EXISTS evidence_relations (
  tenant_id TEXT NOT NULL,
  source_id TEXT NOT NULL,
  target_id TEXT NOT NULL,
  relationship TEXT NOT NULL,
  evidence_json JSONB NOT NULL,
  PRIMARY KEY (tenant_id, source_id, target_id, relationship)
);
CREATE INDEX IF NOT EXISTS idx_evidence_relations_target ON evidence_relations(tenant_id, target_id);
CREATE TABLE IF NOT EXISTS evidence_redteam_runs (
  run_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  scope_id TEXT,
  target_ref TEXT NOT NULL,
  model TEXT,
  status TEXT NOT NULL,
  request_count INTEGER NOT NULL,
  token_count INTEGER NOT NULL,
  cost_usd DOUBLE PRECISION NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  run_json JSONB NOT NULL
);
CREATE TABLE IF NOT EXISTS evidence_redteam_attempts (
  attempt_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  run_id TEXT NOT NULL,
  ordinal INTEGER NOT NULL,
  probe_id TEXT,
  seed TEXT,
  status TEXT NOT NULL,
  oracle_result TEXT,
  request_count INTEGER NOT NULL,
  token_count INTEGER NOT NULL,
  cost_usd DOUBLE PRECISION NOT NULL,
  attempt_json JSONB NOT NULL,
  UNIQUE (tenant_id, run_id, ordinal)
);
CREATE INDEX IF NOT EXISTS idx_evidence_redteam_attempts_run ON evidence_redteam_attempts(tenant_id, run_id, ordinal);
CREATE TABLE IF NOT EXISTS evidence_records (
  record_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  sequence BIGINT NOT NULL,
  record_type TEXT NOT NULL,
  subject_id TEXT NOT NULL,
  canonical_json JSONB NOT NULL,
  record_hash TEXT NOT NULL,
  previous_hash TEXT NOT NULL,
  signature_ed25519_hex TEXT NOT NULL,
  key_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  UNIQUE (tenant_id, sequence)
);
CREATE INDEX IF NOT EXISTS idx_evidence_records_chain ON evidence_records(tenant_id, sequence);
CREATE OR REPLACE FUNCTION reject_evidence_record_mutation() RETURNS trigger AS $$
BEGIN
  RAISE EXCEPTION 'evidence_records is append-only';
END;
$$ LANGUAGE plpgsql;
DROP TRIGGER IF EXISTS evidence_records_no_update ON evidence_records;
CREATE TRIGGER evidence_records_no_update BEFORE UPDATE OR DELETE ON evidence_records
  FOR EACH ROW EXECUTE FUNCTION reject_evidence_record_mutation();

CREATE TABLE IF NOT EXISTS job_dlq (
  dlq_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  tenant_id TEXT NOT NULL,
  kind TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  reason TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  failed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS triage_items (
  tenant_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  scan_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('new', 'confirmed', 'accepted-risk', 'fixed', 'false-positive')),
  assignee TEXT,
  updated_by TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (tenant_id, fingerprint)
);

CREATE TABLE IF NOT EXISTS suppressions (
  suppression_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at TIMESTAMPTZ NOT NULL,
  revoked_at TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_pg_suppressions_tenant_fp ON suppressions(tenant_id, fingerprint);

CREATE TABLE IF NOT EXISTS triage_comments (
  comment_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  author TEXT NOT NULL,
  body TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS policies (
  name TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  yaml_text TEXT NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS webhooks (
  webhook_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  url TEXT NOT NULL,
  secret TEXT NOT NULL,
  events_json JSONB NOT NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS webhook_deliveries (
  delivery_id TEXT PRIMARY KEY,
  webhook_id TEXT NOT NULL REFERENCES webhooks(webhook_id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL,
  event_type TEXT NOT NULL,
  payload_json JSONB NOT NULL,
  signature_hmac TEXT NOT NULL,
  status TEXT NOT NULL,
  http_status INTEGER,
  attempts INTEGER NOT NULL,
  last_error TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS schedules (
  schedule_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  name TEXT NOT NULL,
  target_ref TEXT NOT NULL,
  interval_minutes INTEGER NOT NULL,
  last_sha256 TEXT,
  last_rules_version TEXT,
  last_run_at TIMESTAMPTZ,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notifications (
  notification_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT NOT NULL,
  read BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pg_notifications_tenant ON notifications(tenant_id, created_at DESC);

CREATE TABLE IF NOT EXISTS redteam_v2_runs (
  run_id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  phase TEXT NOT NULL,
  status TEXT NOT NULL,
  target_url TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  payload_json JSONB NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id UUID PRIMARY KEY,
  tenant_id TEXT NOT NULL DEFAULT 'default',
  timestamp TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  action TEXT NOT NULL,
  resource TEXT NOT NULL,
  status INTEGER NOT NULL,
  prev_hash CHAR(64) NOT NULL,
  entry_hash CHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pg_audit_tenant_ts ON audit_log(tenant_id, timestamp DESC);
