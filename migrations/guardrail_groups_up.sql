CREATE TABLE IF NOT EXISTS guardrail_groups (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, name TEXT NOT NULL,
  target TEXT NOT NULL, model TEXT NOT NULL, snapshot_hash TEXT NOT NULL,
  mode TEXT NOT NULL CHECK(mode IN ('disabled','shadow','enforce')),
  updated_at TEXT NOT NULL, PRIMARY KEY(tenant_id,id)
);
CREATE TABLE IF NOT EXISTS guardrail_group_members (
  tenant_id TEXT NOT NULL, group_id TEXT NOT NULL, ordinal INTEGER NOT NULL, guardrail_id TEXT NOT NULL,
  version_hash TEXT NOT NULL, PRIMARY KEY(tenant_id,group_id,ordinal),
  FOREIGN KEY(tenant_id,group_id) REFERENCES guardrail_groups(tenant_id,id),
  FOREIGN KEY(tenant_id,guardrail_id,version_hash) REFERENCES guardrail_versions(tenant_id,guardrail_id,version_hash)
);
CREATE INDEX IF NOT EXISTS guardrail_groups_scope ON guardrail_groups(tenant_id,target,model,mode);
CREATE TABLE IF NOT EXISTS guardrail_feedback (
  tenant_id TEXT NOT NULL, id TEXT NOT NULL, event_id TEXT NOT NULL, actor TEXT NOT NULL,
  classification TEXT NOT NULL CHECK(classification IN ('false-positive','missed-signal')),
  created_at TEXT NOT NULL, PRIMARY KEY(tenant_id,id), UNIQUE(tenant_id,event_id,actor,classification),
  FOREIGN KEY(tenant_id,event_id) REFERENCES guardrail_events(tenant_id,id)
);
