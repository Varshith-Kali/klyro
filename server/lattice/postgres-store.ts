import type { Pool } from "pg";
import { computeLatticeMerkleRoot, decompressLatticeFrame } from "./codec.ts";
import type { ArtifactCoverageMap, LatticeCompressionMetrics, LatticeSnapshotRecord } from "./types.ts";

/**
 * PostgreSQL persistence adapter for Lattice snapshots and coverage maps.
 * Uses the same binary ALTG Zstd-dictionary frames and Merkle chain semantics as SQLite.
 */
export class PostgresLatticeStore {
  private readonly pool: Pool;

  constructor(pool: Pool) {
    this.pool = pool;
  }

  async ensureSchema(): Promise<void> {
    await this.pool.query(`
      CREATE TABLE IF NOT EXISTS lattice_snapshots (
        snapshot_id TEXT PRIMARY KEY,
        scan_id TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        parent_snapshot_id TEXT,
        prev_merkle_root TEXT NOT NULL,
        merkle_root TEXT NOT NULL,
        seal_key_id TEXT NOT NULL,
        seal_signature_hex TEXT NOT NULL,
        node_count INTEGER NOT NULL,
        edge_count INTEGER NOT NULL,
        compression_json JSONB NOT NULL,
        frame_blob BYTEA NOT NULL,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_pg_lattice_snap_tenant ON lattice_snapshots(tenant_id, created_at DESC);
      CREATE INDEX IF NOT EXISTS idx_pg_lattice_snap_scan ON lattice_snapshots(scan_id);

      CREATE TABLE IF NOT EXISTS lattice_coverage (
        scan_id TEXT PRIMARY KEY,
        tenant_id TEXT NOT NULL,
        artifact_id TEXT NOT NULL,
        support_tier TEXT NOT NULL,
        coverage_score DOUBLE PRECISION NOT NULL,
        payload_json JSONB NOT NULL,
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      );
      CREATE INDEX IF NOT EXISTS idx_pg_lattice_cov_tenant ON lattice_coverage(tenant_id, updated_at DESC);
    `);
  }

  async saveSnapshot(
    snapshot: LatticeSnapshotRecord,
    frame: Buffer,
    coverage: ArtifactCoverageMap,
  ): Promise<void> {
    await this.pool.query(
      `INSERT INTO lattice_snapshots
         (snapshot_id, scan_id, tenant_id, parent_snapshot_id, prev_merkle_root, merkle_root,
          seal_key_id, seal_signature_hex, node_count, edge_count, compression_json, frame_blob, created_at)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13)
       ON CONFLICT (snapshot_id) DO NOTHING`,
      [
        snapshot.snapshot_id,
        snapshot.scan_id,
        snapshot.tenant_id,
        snapshot.parent_snapshot_id,
        snapshot.prev_merkle_root,
        snapshot.merkle_root,
        snapshot.seal_key_id,
        snapshot.seal_signature_hex,
        snapshot.node_count,
        snapshot.edge_count,
        JSON.stringify(snapshot.compression),
        frame,
        snapshot.created_at,
      ],
    );

    await this.pool.query(
      `INSERT INTO lattice_coverage
         (scan_id, tenant_id, artifact_id, support_tier, coverage_score, payload_json, updated_at)
       VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7)
       ON CONFLICT (scan_id) DO UPDATE SET
         coverage_score = EXCLUDED.coverage_score,
         payload_json = EXCLUDED.payload_json,
         updated_at = EXCLUDED.updated_at`,
      [
        snapshot.scan_id,
        snapshot.tenant_id,
        coverage.artifact_id,
        coverage.support_tier,
        coverage.coverage_score,
        JSON.stringify(coverage),
        coverage.updated_at,
      ],
    );
  }

  async listSnapshots(tenantId: string): Promise<Array<{ snapshot: LatticeSnapshotRecord; frame: Buffer }>> {
    const res = await this.pool.query(
      `SELECT snapshot_id, scan_id, tenant_id, parent_snapshot_id, prev_merkle_root, merkle_root,
              seal_key_id, seal_signature_hex, node_count, edge_count, compression_json, frame_blob, created_at
       FROM lattice_snapshots
       WHERE tenant_id = $1
       ORDER BY created_at ASC`,
      [tenantId],
    );

    return res.rows.map((r) => ({
      snapshot: {
        snapshot_id: r.snapshot_id as string,
        scan_id: r.scan_id as string,
        tenant_id: r.tenant_id as string,
        parent_snapshot_id: (r.parent_snapshot_id as string | null) ?? null,
        prev_merkle_root: r.prev_merkle_root as string,
        merkle_root: r.merkle_root as string,
        seal_key_id: r.seal_key_id as string,
        seal_signature_hex: r.seal_signature_hex as string,
        node_count: Number(r.node_count),
        edge_count: Number(r.edge_count),
        compression: (typeof r.compression_json === "string"
          ? JSON.parse(r.compression_json)
          : r.compression_json) as LatticeCompressionMetrics,
        created_at: new Date(r.created_at as string).toISOString(),
      },
      frame: Buffer.from(r.frame_blob as Uint8Array),
    }));
  }

  async verifyAllTenantSnapshots(tenantId: string): Promise<{
    total: number;
    verified: number;
    corrupted: string[];
  }> {
    const rows = await this.listSnapshots(tenantId);
    const corrupted: string[] = [];
    for (const { snapshot, frame } of rows) {
      try {
        const decoded = decompressLatticeFrame(frame);
        const { merkle_root } = computeLatticeMerkleRoot(decoded.nodes, decoded.edges, snapshot.prev_merkle_root);
        if (merkle_root !== snapshot.merkle_root) {
          corrupted.push(snapshot.snapshot_id);
        }
      } catch {
        corrupted.push(snapshot.snapshot_id);
      }
    }
    return { total: rows.length, verified: rows.length - corrupted.length, corrupted };
  }

  async deleteScan(tenantId: string, scanId: string): Promise<{ deleted_snapshots: number }> {
    const res = await this.pool.query(
      `DELETE FROM lattice_snapshots WHERE tenant_id = $1 AND scan_id = $2`,
      [tenantId, scanId],
    );
    await this.pool.query(
      `DELETE FROM lattice_coverage WHERE tenant_id = $1 AND scan_id = $2`,
      [tenantId, scanId],
    );
    return { deleted_snapshots: res.rowCount ?? 0 };
  }
}
