-- Export or back up the feature tables before applying this reversal.
DROP TABLE IF EXISTS guardrail_events;
DROP TABLE IF EXISTS guardrail_audit;
DROP TABLE IF EXISTS guardrail_attachments;
DROP TABLE IF EXISTS guardrail_validation_runs;
DROP TABLE IF EXISTS guardrail_candidates;
DROP TABLE IF EXISTS guardrail_versions;
DROP TABLE IF EXISTS guardrails;
DELETE FROM schema_migrations WHERE version = 7 AND name = 'automatic_custom_guardrails';
