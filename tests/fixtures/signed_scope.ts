import type { DatabaseSync } from "node:sqlite";
import { createRedTeamV2Run, DEFENSIVE_PROBES } from "../../server/redteam-engine.ts";
import { SigningKeyring } from "../../server/security.ts";

/** Unit fixtures use real Ed25519 scopes; production authorization checks remain enabled. */
export function createScopedTestRun(db: DatabaseSync, input: Parameters<typeof createRedTeamV2Run>[1], allowlist: string[]) {
  const keyring = new SigningKeyring(db);
  const claims = { scope_id: input.scope_id, tenant_id: input.tenant_id, authorized_by: "unit-test-operator", allowed_hosts: allowlist,
    allowed_probes: DEFENSIVE_PROBES.map((probe) => probe.category), issued_at: new Date().toISOString(), expires_at_epoch_ms: Date.now() + 3_600_000 };
  const signature = keyring.sign(JSON.stringify(claims));
  const payload = { claims, signature_hex: signature.signature_hex, key_id: signature.key_id, verifying_key_hex: signature.verifying_key_hex };
  db.prepare("INSERT OR IGNORE INTO redteam_scopes(scope_id,tenant_id,created_at,authorized_by,payload_json) VALUES(?,?,?,?,?)").run(input.scope_id, input.tenant_id, claims.issued_at, claims.authorized_by, JSON.stringify(payload));
  return createRedTeamV2Run(db, input, allowlist);
}
