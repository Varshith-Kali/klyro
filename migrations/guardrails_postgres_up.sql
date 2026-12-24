\set ON_ERROR_STOP on
BEGIN;
\ir guardrails_up.sql
\ir guardrail_groups_up.sql
\ir guardrail_execution_preview_up.sql
CREATE OR REPLACE FUNCTION guardrail_reject_version_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'guardrail version is immutable';
END;
$$;
DROP TRIGGER IF EXISTS guardrail_versions_immutable ON guardrail_versions;
CREATE TRIGGER guardrail_versions_immutable
BEFORE UPDATE OR DELETE ON guardrail_versions
FOR EACH ROW EXECUTE FUNCTION guardrail_reject_version_mutation();
INSERT INTO schema_migrations (version,name)
VALUES (7,'automatic_custom_guardrails'),(8,'guardrail_policy_groups'),(9,'guardrail_execution_preview') ON CONFLICT (version) DO NOTHING;
COMMIT;
