\set ON_ERROR_STOP on
BEGIN;
\ir guardrail_execution_preview_down.sql
\ir guardrail_groups_down.sql
\ir guardrails_down.sql
DROP FUNCTION IF EXISTS guardrail_reject_version_mutation();
DELETE FROM schema_migrations WHERE version IN (7,8,9);
COMMIT;
