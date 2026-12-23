CREATE TABLE IF NOT EXISTS guardrails (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, target TEXT NOT NULL, model TEXT NOT NULL,
  created_at TEXT NOT NULL, actor TEXT NOT NULL, PRIMARY KEY (tenant_id,id)
);
CREATE TABLE IF NOT EXISTS guardrail_versions (
  tenant_id TEXT NOT NULL, guardrail_id TEXT NOT NULL, version_hash TEXT NOT NULL,
  policy_json TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id,guardrail_id,version_hash),
  FOREIGN KEY (tenant_id,guardrail_id) REFERENCES guardrails(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS guardrail_candidates (
  tenant_id TEXT NOT NULL, guardrail_id TEXT NOT NULL, version_hash TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('Draft','Validating','Ready','Failed','Insufficient evidence')),
  evidence_ref TEXT, PRIMARY KEY (tenant_id,guardrail_id,version_hash),
  FOREIGN KEY (tenant_id,guardrail_id,version_hash) REFERENCES guardrail_versions(tenant_id,guardrail_id,version_hash)
);
CREATE TABLE IF NOT EXISTS guardrail_validation_runs (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, guardrail_id TEXT NOT NULL, version_hash TEXT NOT NULL,
  result_json TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (tenant_id,id)
);
CREATE TABLE IF NOT EXISTS guardrail_attachments (
  tenant_id TEXT NOT NULL, guardrail_id TEXT NOT NULL, version_hash TEXT NOT NULL,
  mode TEXT NOT NULL CHECK (mode IN ('shadow','enforce','disabled','retired')),
  updated_at TEXT NOT NULL, PRIMARY KEY (tenant_id,guardrail_id),
  FOREIGN KEY (tenant_id,guardrail_id,version_hash) REFERENCES guardrail_versions(tenant_id,guardrail_id,version_hash)
);
CREATE TABLE IF NOT EXISTS guardrail_events (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, target TEXT NOT NULL, model TEXT NOT NULL,
  session_id TEXT, direction TEXT NOT NULL, decision_json TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY (tenant_id,id)
);
CREATE INDEX IF NOT EXISTS guardrail_events_recent ON guardrail_events(tenant_id,created_at DESC);
CREATE TABLE IF NOT EXISTS guardrail_audit (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  resource TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, PRIMARY KEY (tenant_id,id)
);
