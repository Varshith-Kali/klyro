\set ON_ERROR_STOP on
BEGIN;
\ir guardrail_groups_down.sql
\ir guardrails_down.sql
DROP FUNCTION IF EXISTS guardrail_reject_version_mutation();
COMMIT;
