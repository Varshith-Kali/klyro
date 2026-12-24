CREATE TABLE IF NOT EXISTS guardrail_execution_preview (
  tenant_id TEXT NOT NULL,
  id TEXT NOT NULL,
  tool TEXT NOT NULL,
  risk TEXT NOT NULL,
  decision_json TEXT NOT NULL,
  status TEXT NOT NULL CHECK(status IN ('pending','reviewed','denied','recorded')),
  evidence_ref TEXT NOT NULL,
  review_evidence_ref TEXT,
  created_at TEXT NOT NULL,
  PRIMARY KEY(tenant_id,id)
);
CREATE INDEX IF NOT EXISTS guardrail_execution_preview_status ON guardrail_execution_preview(tenant_id,status,created_at);
