import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { DEFAULT_POLICY_YAML } from "./scanner.ts";
import {migrateGuardrailExecutionPreview,migrateGuardrailGroups,migrateGuardrails} from './guardrail-migration.ts';

export interface MigrationRecord {
  version: number;
  name: string;
  applied_at: string;
}

interface MigrationDef {
  version: number;
  name: string;
  up: (db: DatabaseSync) => void;
}

function addColumnIfMissing(db: DatabaseSync, table: string, column: string, colDef: string) {
  const cols = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  if (!cols.some((c) => c.name === column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${colDef};`);
  }
}

const MIGRATIONS: MigrationDef[] = [
  {
    version: 1,
    name: "initial_core_tables",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS auth_users (
          id TEXT PRIMARY KEY,
          username TEXT UNIQUE NOT NULL,
          role TEXT NOT NULL,
          password_salt TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS scans (
          id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          file_name TEXT NOT NULL,
          sha256 TEXT NOT NULL,
          format TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          verdict TEXT NOT NULL,
          policy_verdict TEXT NOT NULL,
          findings_count INTEGER NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS policies (
          name TEXT PRIMARY KEY,
          yaml_text TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          updated_by TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS bench_runs (
          run_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS redteam_scopes (
          scope_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          authorized_by TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS redteam_runs (
          run_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          target_host TEXT NOT NULL,
          tool TEXT NOT NULL,
          status TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS preflight_reports (
          preflight_id TEXT PRIMARY KEY,
          checked_at TEXT NOT NULL,
          target_host TEXT NOT NULL,
          passed INTEGER NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS fp_reviews (
          review_id TEXT PRIMARY KEY,
          created_at TEXT NOT NULL,
          run_id TEXT NOT NULL,
          disposition TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
          id TEXT PRIMARY KEY,
          timestamp TEXT NOT NULL,
          actor TEXT NOT NULL,
          role TEXT NOT NULL,
          action TEXT NOT NULL,
          resource TEXT NOT NULL,
          status INTEGER NOT NULL,
          prev_hash TEXT NOT NULL,
          entry_hash TEXT NOT NULL
        );
      `);
    },
  },
  {
    version: 2,
    name: "multi_tenant_columns_and_security_tables",
    up: (db) => {
      addColumnIfMissing(db, "auth_users", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "scans", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "scans", "project_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "policies", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "bench_runs", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "redteam_scopes", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "redteam_runs", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "preflight_reports", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "fp_reviews", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");
      addColumnIfMissing(db, "audit_log", "tenant_id", "TEXT NOT NULL DEFAULT 'default'");

      db.exec(`
        CREATE INDEX IF NOT EXISTS idx_scans_tenant_created ON scans(tenant_id, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_log(tenant_id, timestamp DESC);

        CREATE TABLE IF NOT EXISTS api_keys (
          key_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          name TEXT NOT NULL,
          prefix TEXT NOT NULL,
          salt TEXT NOT NULL,
          key_hash TEXT NOT NULL,
          role TEXT NOT NULL,
          scopes_json TEXT NOT NULL,
          created_by TEXT NOT NULL,
          created_at TEXT NOT NULL,
          expires_at TEXT,
          revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_api_keys_prefix ON api_keys(prefix);

        CREATE TABLE IF NOT EXISTS signing_keys (
          key_id TEXT PRIMARY KEY,
          status TEXT NOT NULL,
          public_key_der_hex TEXT NOT NULL,
          created_at TEXT NOT NULL,
          rotated_at TEXT
        );
      `);
    },
  },
  {
    version: 3,
    name: "durable_jobs_triage_integrations_redteam_v2",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS jobs (
          job_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          state TEXT NOT NULL,
          idempotency_key TEXT,
          payload_json TEXT NOT NULL,
          checkpoint_json TEXT,
          result_json TEXT,
          error_message TEXT,
          attempts INTEGER NOT NULL DEFAULT 0,
          max_attempts INTEGER NOT NULL DEFAULT 3,
          timeout_ms INTEGER NOT NULL DEFAULT 60000,
          next_run_at INTEGER NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          started_at TEXT,
          completed_at TEXT
        );
        CREATE UNIQUE INDEX IF NOT EXISTS idx_jobs_tenant_idem
          ON jobs(tenant_id, idempotency_key)
          WHERE idempotency_key IS NOT NULL;
        CREATE INDEX IF NOT EXISTS idx_jobs_state_next ON jobs(state, next_run_at);

        CREATE TABLE IF NOT EXISTS job_dlq (
          dlq_id TEXT PRIMARY KEY,
          job_id TEXT NOT NULL,
          tenant_id TEXT NOT NULL,
          kind TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          reason TEXT NOT NULL,
          attempts INTEGER NOT NULL,
          failed_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS triage_items (
          fingerprint TEXT NOT NULL,
          tenant_id TEXT NOT NULL,
          scan_id TEXT NOT NULL,
          finding_id TEXT NOT NULL,
          title TEXT NOT NULL,
          severity TEXT NOT NULL,
          category TEXT NOT NULL,
          status TEXT NOT NULL,
          assignee TEXT,
          updated_by TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          PRIMARY KEY (tenant_id, fingerprint)
        );

        CREATE TABLE IF NOT EXISTS suppressions (
          suppression_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          fingerprint TEXT NOT NULL,
          reason TEXT NOT NULL,
          created_by TEXT NOT NULL,
          created_at TEXT NOT NULL,
          expires_at TEXT NOT NULL,
          revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_suppressions_tenant_fp ON suppressions(tenant_id, fingerprint);

        CREATE TABLE IF NOT EXISTS triage_comments (
          comment_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          fingerprint TEXT NOT NULL,
          author TEXT NOT NULL,
          body TEXT NOT NULL,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS webhooks (
          webhook_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          url TEXT NOT NULL,
          secret TEXT NOT NULL,
          events_json TEXT NOT NULL,
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS webhook_deliveries (
          delivery_id TEXT PRIMARY KEY,
          webhook_id TEXT NOT NULL,
          tenant_id TEXT NOT NULL,
          event_type TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          signature_hmac TEXT NOT NULL,
          status TEXT NOT NULL,
          http_status INTEGER,
          attempts INTEGER NOT NULL,
          last_error TEXT,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS schedules (
          schedule_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          name TEXT NOT NULL,
          target_ref TEXT NOT NULL,
          interval_minutes INTEGER NOT NULL,
          last_sha256 TEXT,
          last_rules_version TEXT,
          last_run_at TEXT,
          enabled INTEGER NOT NULL DEFAULT 1,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS notifications (
          notification_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          severity TEXT NOT NULL,
          kind TEXT NOT NULL,
          title TEXT NOT NULL,
          detail TEXT NOT NULL,
          read INTEGER NOT NULL DEFAULT 0,
          created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_notifications_tenant ON notifications(tenant_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS redteam_v2_runs (
          run_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          phase TEXT NOT NULL,
          status TEXT NOT NULL,
          target_url TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          payload_json TEXT NOT NULL
        );
      `);
    },
  },
  {
    version: 4,
    name: "enterprise_queue_lanes_and_osv_cache",
    up: (db) => {
      addColumnIfMissing(db, "jobs", "lane", "TEXT NOT NULL DEFAULT 'normal'");
      addColumnIfMissing(db, "jobs", "priority", "INTEGER NOT NULL DEFAULT 10");
      addColumnIfMissing(db, "jobs", "estimated_bytes", "INTEGER NOT NULL DEFAULT 0");
      addColumnIfMissing(db, "jobs", "worker_id", "TEXT");
      addColumnIfMissing(db, "jobs", "lease_expires_at", "INTEGER");
      addColumnIfMissing(db, "jobs", "heartbeat_at", "TEXT");

      db.exec(`
        CREATE INDEX IF NOT EXISTS idx_jobs_lane_priority ON jobs(state, priority ASC, next_run_at ASC);

        CREATE TABLE IF NOT EXISTS osv_cache (
          cache_key TEXT PRIMARY KEY,
          ecosystem TEXT NOT NULL,
          package_name TEXT NOT NULL,
          version TEXT NOT NULL,
          payload_json TEXT NOT NULL,
          fetched_at TEXT NOT NULL,
          ttl_seconds INTEGER NOT NULL DEFAULT 86400
        );
        CREATE INDEX IF NOT EXISTS idx_osv_cache_fetched ON osv_cache(fetched_at DESC);
      `);
    },
  },
  {
    version: 5,
    name: "relational_evidence_store",
    up: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS evidence_scans (
          scan_id TEXT NOT NULL,
          tenant_id TEXT NOT NULL,
          scanned_at TEXT NOT NULL,
          model_ref TEXT NOT NULL,
          revision TEXT,
          verdict TEXT NOT NULL,
          policy_verdict TEXT NOT NULL,
          report_json TEXT NOT NULL,
          evidence_record_id TEXT,
          PRIMARY KEY (tenant_id, scan_id)
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_scans_tenant_time ON evidence_scans(tenant_id, scanned_at DESC);

        CREATE TABLE IF NOT EXISTS evidence_artifacts (
          artifact_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          scan_id TEXT NOT NULL,
          path TEXT NOT NULL,
          size_bytes INTEGER NOT NULL,
          sha256 TEXT NOT NULL,
          format TEXT NOT NULL,
          disposition TEXT NOT NULL,
          coverage_class TEXT NOT NULL,
          bytes_inspected INTEGER NOT NULL,
          skip_reason TEXT,
          artifact_json TEXT NOT NULL,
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
          gap_json TEXT NOT NULL,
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
          duration_ms REAL NOT NULL,
          raw_output_ref TEXT,
          output_json TEXT NOT NULL,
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
          agreeing_tools_json TEXT NOT NULL,
          evidence_json TEXT NOT NULL,
          lifecycle_status TEXT NOT NULL,
          finding_json TEXT NOT NULL,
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
          reasons_json TEXT NOT NULL,
          decision_json TEXT NOT NULL,
          PRIMARY KEY (tenant_id, scan_id)
        );

        CREATE TABLE IF NOT EXISTS evidence_components (
          component_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          scan_id TEXT NOT NULL,
          name TEXT NOT NULL,
          version TEXT,
          purl TEXT,
          license TEXT,
          component_json TEXT NOT NULL,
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
          vulnerability_json TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_vulnerabilities_scan ON evidence_vulnerabilities(tenant_id, scan_id);

        CREATE TABLE IF NOT EXISTS evidence_relations (
          tenant_id TEXT NOT NULL,
          source_id TEXT NOT NULL,
          target_id TEXT NOT NULL,
          relationship TEXT NOT NULL,
          evidence_json TEXT NOT NULL,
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
          cost_usd REAL NOT NULL,
          created_at TEXT NOT NULL,
          run_json TEXT NOT NULL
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
          cost_usd REAL NOT NULL,
          attempt_json TEXT NOT NULL,
          UNIQUE (tenant_id, run_id, ordinal)
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_redteam_attempts_run ON evidence_redteam_attempts(tenant_id, run_id, ordinal);

        CREATE TABLE IF NOT EXISTS evidence_records (
          record_id TEXT PRIMARY KEY,
          tenant_id TEXT NOT NULL,
          sequence INTEGER NOT NULL,
          record_type TEXT NOT NULL,
          subject_id TEXT NOT NULL,
          canonical_json TEXT NOT NULL,
          record_hash TEXT NOT NULL,
          previous_hash TEXT NOT NULL,
          signature_ed25519_hex TEXT NOT NULL,
          key_id TEXT NOT NULL,
          created_at TEXT NOT NULL,
          UNIQUE (tenant_id, sequence)
        );
        CREATE INDEX IF NOT EXISTS idx_evidence_records_chain ON evidence_records(tenant_id, sequence);
        CREATE TRIGGER IF NOT EXISTS evidence_records_no_update
          BEFORE UPDATE ON evidence_records BEGIN SELECT RAISE(ABORT, 'evidence_records is append-only'); END;
        CREATE TRIGGER IF NOT EXISTS evidence_records_no_delete
          BEFORE DELETE ON evidence_records BEGIN SELECT RAISE(ABORT, 'evidence_records is append-only'); END;
      `);
    },
  },
  { version: 6, name: "judge_review_datasets", up: db => { db.exec(`CREATE TABLE IF NOT EXISTS judge_review_datasets (tenant_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL, updated_at TEXT NOT NULL)`); } },
  { version: 7, name: 'automatic_custom_guardrails', up:migrateGuardrails },
  { version: 8, name: 'guardrail_policy_groups', up:migrateGuardrailGroups },
  { version: 9, name: 'guardrail_execution_preview', up:migrateGuardrailExecutionPreview },
];

export function initDatabase(dbPath: string): DatabaseSync {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA busy_timeout = 5000;
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const applied = new Set(
    (db.prepare("SELECT version FROM schema_migrations").all() as Array<{ version: number }>).map(
      (r) => r.version,
    ),
  );

  for (const m of MIGRATIONS) {
    if (!applied.has(m.version)) {
      db.exec("BEGIN");
      try {
        m.up(db);
        db.prepare("INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)").run(
          m.version,
          m.name,
          new Date().toISOString(),
        );
        db.exec("COMMIT");
      } catch (err) {
        db.exec("ROLLBACK");
        throw err;
      }
    }
  }

  const existingPolicy = db
    .prepare("SELECT name FROM policies WHERE name = ?")
    .get("enterprise-ai-default");
  if (!existingPolicy) {
    db.prepare(
      "INSERT INTO policies (name, yaml_text, updated_at, updated_by, tenant_id) VALUES (?, ?, ?, ?, ?)",
    ).run("enterprise-ai-default", DEFAULT_POLICY_YAML, new Date().toISOString(), "system", "default");
  }

  return db;
}

export function getAppliedMigrations(db: DatabaseSync): MigrationRecord[] {
  return db
    .prepare("SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC")
    .all() as unknown as MigrationRecord[];
}

export function runRetentionPrune(
  db: DatabaseSync,
  retentionDays: number,
  tenantId?: string,
): { pruned_scans: number; pruned_jobs: number; pruned_notifications: number; cutoff_iso: string } {
  const cutoffIso = new Date(Date.now() - Math.max(1, retentionDays) * 86_400_000).toISOString();
  const scopeClause = tenantId ? " AND tenant_id = ?" : "";
  const args = tenantId ? [cutoffIso, tenantId] : [cutoffIso];

  const r1 = db.prepare(`DELETE FROM scans WHERE created_at < ?${scopeClause}`).run(...args);
  const r2 = db
    .prepare(
      `DELETE FROM jobs WHERE state IN ('done', 'failed', 'timed_out') AND created_at < ?${scopeClause}`,
    )
    .run(...args);
  const r3 = db.prepare(`DELETE FROM notifications WHERE created_at < ?${scopeClause}`).run(...args);

  return {
    pruned_scans: Number(r1.changes || 0),
    pruned_jobs: Number(r2.changes || 0),
    pruned_notifications: Number(r3.changes || 0),
    cutoff_iso: cutoffIso,
  };
}

export function backupDatabaseFile(db: DatabaseSync, sourcePath: string, backupPath: string): {
  backup_path: string;
  size_bytes: number;
  created_at: string;
} {
  if (sourcePath === ":memory:") {
    throw new Error("Cannot file-backup an in-memory SQLite database");
  }
  const destination=path.resolve(backupPath);
  if(fs.existsSync(destination)||fs.existsSync(destination+"-wal")||fs.existsSync(destination+"-shm"))throw new Error("Backup destination must be a new database path.");
  fs.mkdirSync(path.dirname(destination), { recursive: true });
  const stagingDir=fs.mkdtempSync(path.join(path.dirname(destination),".klyro-backup-"));
  const staged=path.join(stagingDir,"snapshot.sqlite");
  try{
    // SQLite holds a consistent read snapshot even while another connection writes WAL.
    db.prepare("VACUUM INTO ?").run(staged);
    fs.chmodSync(staged,0o600);
    const probe=new DatabaseSync(staged,{readOnly:true});
    try{
      const check=probe.prepare("PRAGMA integrity_check").get() as {integrity_check:string};
      if(check.integrity_check!=="ok")throw new Error("Backup snapshot failed integrity check.");
    }finally{probe.close();}
    // Publish the finished snapshot atomically without replacing a pre-existing file.
    fs.linkSync(staged,destination);
  }finally{
    if(fs.existsSync(staged))fs.unlinkSync(staged);
    fs.rmdirSync(stagingDir);
  }
  const stat = fs.statSync(backupPath);
  return {
    backup_path: backupPath,
    size_bytes: stat.size,
    created_at: new Date().toISOString(),
  };
}

export function restoreDatabaseFile(backupPath: string, targetPath: string): {
  restored: boolean;
  migrations: MigrationRecord[];
} {
  if(backupPath===":memory:"||targetPath===":memory:")throw new Error("Restore requires persistent file paths.");
  if (!fs.existsSync(backupPath)) {
    throw new Error(`Backup file not found: ${backupPath}`);
  }
  // Restore into a fresh database. Never replace a live database or remove its WAL.
  const target=path.resolve(targetPath);
  if(fs.existsSync(target)||fs.existsSync(target+"-wal")||fs.existsSync(target+"-shm"))throw new Error("Restore requires a fresh destination. Stop the service and switch to the validated restored database separately.");
  const probe = new DatabaseSync(backupPath,{readOnly:true});
  try {
    const check = probe.prepare("PRAGMA integrity_check").get() as { integrity_check: string };
    if (check.integrity_check !== "ok") {
      throw new Error(`Backup failed SQLite integrity_check: ${check.integrity_check}`);
    }
    backupDatabaseFile(probe,backupPath,target);
  } finally {
    probe.close();
  }

  const reopened = initDatabase(targetPath);
  try {
    return { restored: true, migrations: getAppliedMigrations(reopened) };
  } finally {
    reopened.close();
  }
}

export function exportTenantData(db: DatabaseSync, tenantId: string) {
  return {
    tenant_id: tenantId,
    exported_at: new Date().toISOString(),
    scans: db.prepare("SELECT * FROM scans WHERE tenant_id = ? ORDER BY created_at DESC").all(tenantId),
    jobs: db.prepare("SELECT * FROM jobs WHERE tenant_id = ? ORDER BY created_at DESC").all(tenantId),
    triage_items: db.prepare("SELECT * FROM triage_items WHERE tenant_id = ?").all(tenantId),
    suppressions: db.prepare("SELECT * FROM suppressions WHERE tenant_id = ?").all(tenantId),
    triage_comments: db.prepare("SELECT * FROM triage_comments WHERE tenant_id = ?").all(tenantId),
    policies: db.prepare("SELECT * FROM policies WHERE tenant_id = ?").all(tenantId),
    redteam_scopes: db.prepare("SELECT * FROM redteam_scopes WHERE tenant_id = ?").all(tenantId),
    redteam_runs: db.prepare("SELECT * FROM redteam_runs WHERE tenant_id = ?").all(tenantId),
    redteam_v2_runs: db.prepare("SELECT * FROM redteam_v2_runs WHERE tenant_id = ?").all(tenantId),
    schedules: db.prepare("SELECT * FROM schedules WHERE tenant_id = ?").all(tenantId),
    notifications: db.prepare("SELECT * FROM notifications WHERE tenant_id = ?").all(tenantId),
    audit_log: db.prepare("SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY rowid DESC").all(tenantId),
  };
}

export function deleteTenantData(db: DatabaseSync, tenantId: string): Record<string, number> {
  const tables = [
    "scans",
    "jobs",
    "job_dlq",
    "triage_items",
    "suppressions",
    "triage_comments",
    "policies",
    "bench_runs",
    "redteam_scopes",
    "redteam_runs",
    "redteam_v2_runs",
    "judge_review_datasets",
    "preflight_reports",
    "fp_reviews",
    "webhooks",
    "webhook_deliveries",
    "schedules",
    "notifications",
    "api_keys",
  ];
  const deleted: Record<string, number> = {};
  db.exec("BEGIN");
  try {
    for (const table of tables) {
      const r = db.prepare(`DELETE FROM ${table} WHERE tenant_id = ?`).run(tenantId);
      deleted[table] = Number(r.changes || 0);
    }
    db.exec("COMMIT");
  } catch (err) {
    db.exec("ROLLBACK");
    throw err;
  }
  return deleted;
}
