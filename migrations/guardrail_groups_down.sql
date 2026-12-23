DROP TABLE IF EXISTS guardrail_feedback;
DROP TABLE IF EXISTS guardrail_group_members;
DROP TABLE IF EXISTS guardrail_groups;
DELETE FROM schema_migrations WHERE version=8 AND name='guardrail_policy_groups';
