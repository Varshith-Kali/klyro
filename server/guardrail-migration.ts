import fs from 'node:fs';
import type {DatabaseSync} from 'node:sqlite';

export function migrateGuardrails(db:DatabaseSync){
  db.exec(fs.readFileSync(new URL('../migrations/guardrails_up.sql',import.meta.url),'utf8'));
  db.exec(`CREATE TRIGGER IF NOT EXISTS guardrail_versions_no_update
    BEFORE UPDATE ON guardrail_versions BEGIN SELECT RAISE(ABORT,'guardrail version is immutable'); END;
    CREATE TRIGGER IF NOT EXISTS guardrail_versions_no_delete
    BEFORE DELETE ON guardrail_versions BEGIN SELECT RAISE(ABORT,'guardrail version is immutable'); END;`);
}

export function migrateGuardrailGroups(db:DatabaseSync){
  db.exec(fs.readFileSync(new URL('../migrations/guardrail_groups_up.sql',import.meta.url),'utf8'));
}

export function migrateGuardrailExecutionPreview(db:DatabaseSync){
  db.exec(fs.readFileSync(new URL('../migrations/guardrail_execution_preview_up.sql',import.meta.url),'utf8'));
}
