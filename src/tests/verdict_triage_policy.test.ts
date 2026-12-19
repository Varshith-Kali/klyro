import { describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { initDatabase } from "../../server/db.ts";
import {
  evaluateExpandedCorpusAccuracy,
  mergeVerdictsV2,
  staticInspectBytesV2,
  type ExtendedFinding,
} from "../../server/verdict.ts";
import {
  addTriageComment,
  compareScanFindings,
  createSuppression,
  getActiveSuppression,
  listTriageComments,
  listTriageItems,
  syncFindingsToTriage,
  updateTriageItem,
} from "../../server/triage.ts";
import { DEFAULT_POLICY_V2_YAML, evaluatePolicyV2, parsePolicyV2 } from "../../server/policies.ts";
import {
  createSchedule,
  evaluateScheduleDrift,
  listNotifications,
  signWebhookPayload,
  validateCycloneDx16,
  verifyWebhookSignature,
} from "../../server/integrations.ts";
import { buildCycloneDxSbom, fingerprintBuffer, WARDEN_VERSION } from "../../server/scanner.ts";

function makeTempDb(name: string) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), `warden-vtp-${name}-`));
  const dbPath = path.join(dir, "test.sqlite");
  const db = initDatabase(dbPath);
  return {
    db,
    cleanup: () => {
      try {
        db.close();
      } catch {
        // ignore
      }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
    },
  };
}

describe("B3: Verdict Engine v2, Expanded Static Checks & Corpus Accuracy", () => {
  it("returns explicit 'unknown' verdict when zero scanners succeed (never false clean)", () => {
    const consensus = mergeVerdictsV2([
      {
        tool: "modelscan",
        tool_version: "unavailable",
        outcome: "tool_unavailable",
        finding_count: 0,
        duration_ms: 1,
        command_hash: "h1",
        diagnostic: "Not installed",
      },
      {
        tool: "fickling",
        tool_version: "0.1.0",
        outcome: "error",
        finding_count: 0,
        duration_ms: 5,
        command_hash: "h2",
        diagnostic: "Timed out",
      },
    ]);
    expect(consensus.merged_verdict).toBe("unknown");
    expect(consensus.explanation).toContain("UNKNOWN");
    expect(consensus.tools_agreed).toBe(false);
    expect(consensus.conflicts.length).toBe(2);
  });

  it("routes tool disagreement to REVIEW even when a malicious tool has call evidence", () => {
    const consensus = mergeVerdictsV2([
      {
        tool: "warden-native-static",
        tool_version: WARDEN_VERSION,
        outcome: "malicious",
        finding_count: 1,
        duration_ms: 2,
        command_hash: "h1",
        diagnostic: "Found os.system",
        evidence: ["GLOBAL os.system"],
      },
      {
        tool: "modelscan",
        tool_version: "0.8.0",
        outcome: "clean",
        finding_count: 0,
        duration_ms: 10,
        command_hash: "h2",
        diagnostic: "No findings",
      },
    ]);
    expect(consensus.merged_verdict).toBe("review");
    expect(consensus.tools_agreed).toBe(false);
    expect(consensus.conflicts.length).toBeGreaterThan(0);
    expect(consensus.weighted_score).toBeGreaterThan(0);
  });

  it("requires resolved dangerous opcode evidence before MALICIOUS", () => {
    const consensus = mergeVerdictsV2([{
      tool: "warden-native-static",
      tool_version: WARDEN_VERSION,
      outcome: "malicious",
      finding_count: 1,
      duration_ms: 2,
      command_hash: "h1",
      diagnostic: "GLOBAL os.system",
      evidence: ["GLOBAL os.system at byte offset 3"],
    }]);
    expect(consensus.merged_verdict).toBe("malicious");

    const unresolved = mergeVerdictsV2([{
      tool: "fickling",
      tool_version: "0.1.7",
      outcome: "malicious",
      finding_count: 1,
      duration_ms: 4,
      command_hash: "h-unres",
      diagnostic: "Generic suspicious heuristic without resolved dangerous callable",
      evidence: ["torch._utils._rebuild_tensor_v2"],
    }]);
    expect(unresolved.merged_verdict).toBe("review");
  });

  it("detects overlapping SafeTensors tensor data_offsets (aliasing/tampering)", () => {
    const hdr = Buffer.from(
      '{"a":{"dtype":"F32","shape":[4],"data_offsets":[0,16]},"b":{"dtype":"F32","shape":[4],"data_offsets":[8,24]}}',
      "utf8",
    );
    const len = Buffer.alloc(8);
    len.writeBigUInt64LE(BigInt(hdr.length), 0);
    const buf = Buffer.concat([len, hdr, Buffer.alloc(24, 0)]);
    const fp = fingerprintBuffer("overlap.safetensors", buf, false);
    const findings = staticInspectBytesV2(fp, buf);
    expect(findings.some((f) => /overlapping tensor data_offsets/i.test(f.title))).toBe(true);
  });

  it("achieves 1.0 precision, 1.0 recall, and 0.0 false-positive rate across the expanded inert control corpus", () => {
    const accuracy = evaluateExpandedCorpusAccuracy();
    expect(accuracy.total_fixtures).toBeGreaterThanOrEqual(12);
    expect(accuracy.overall.precision).toBe(1);
    expect(accuracy.overall.recall).toBe(1);
    expect(accuracy.overall.false_positive_rate).toBe(0);
    expect(accuracy.per_detector.length).toBeGreaterThanOrEqual(4);
    for (const det of accuracy.per_detector) {
      expect(det.false_positives).toBe(0);
    }
  });
});

describe("B4: Triage Workflow, Expiring Suppressions & Scan Regressions", () => {
  const sampleFinding: ExtendedFinding = {
    id: "FND-001",
    rule_id: "WDN-PKL-001",
    detector: "pickle_global",
    fingerprint: "fp-pickle-os-system",
    severity: "critical",
    category: "deserialization",
    title: "Unsafe pickle operator: os.system",
    tool: "warden-native-static",
    tool_version: WARDEN_VERSION,
    artifact_hash: "a".repeat(64),
    evidence: ["GLOBAL os.system"],
    remediation: "Use SafeTensors",
    owasp_llm_top10: "LLM05: Supply Chain Vulnerabilities",
    mitre_atlas: "AML.T0010: ML Supply Chain Compromise",
    cwe: "CWE-502: Deserialization of Untrusted Data",
  };

  it("tracks lifecycle states, enforces mandatory suppression reason & future expiry, and records comments", () => {
    const { db, cleanup } = makeTempDb("triage");
    try {
      syncFindingsToTriage(db, "t1", "SCAN-1", [sampleFinding]);
      const items = listTriageItems(db, "t1");
      expect(items.length).toBe(1);
      expect(items[0].status).toBe("new");

      const updated = updateTriageItem(
        db,
        "t1",
        sampleFinding.fingerprint,
        { status: "confirmed", assignee: "alice@corp.test" },
        "secops",
      );
      expect(updated?.status).toBe("confirmed");
      expect(updated?.assignee).toBe("alice@corp.test");

      // Reject missing/short reason
      expect(() =>
        createSuppression(
          db,
          "t1",
          {
            fingerprint: sampleFinding.fingerprint,
            reason: "   ",
            expires_at: new Date(Date.now() + 86_400_000).toISOString(),
          },
          "secops",
        ),
      ).toThrow(/reason/i);

      // Reject past expiry
      expect(() =>
        createSuppression(
          db,
          "t1",
          {
            fingerprint: sampleFinding.fingerprint,
            reason: "Valid ticket #1234",
            expires_at: new Date(Date.now() - 10_000).toISOString(),
          },
          "secops",
        ),
      ).toThrow(/future/i);

      // Accept valid future suppression
      const sup = createSuppression(
        db,
        "t1",
        {
          fingerprint: sampleFinding.fingerprint,
          reason: "Temporary migration window JIRA-4421",
          expires_at: new Date(Date.now() + 7 * 86_400_000).toISOString(),
        },
        "secops",
      );
      expect(sup.suppression_id).toBeTruthy();

      const active = getActiveSuppression(db, "t1", sampleFinding.fingerprint);
      expect(active?.suppression_id).toBe(sup.suppression_id);

      addTriageComment(db, "t1", sampleFinding.fingerprint, "alice", "Verified safe conversion PR in progress");
      const comments = listTriageComments(db, "t1", sampleFinding.fingerprint);
      expect(comments.length).toBe(1);
      expect(comments[0].body).toContain("PR in progress");
    } finally {
      cleanup();
    }
  });

  it("computes scan-to-scan regression diffs (new, fixed, persistent)", () => {
    const f2: ExtendedFinding = {
      ...sampleFinding,
      id: "FND-002",
      rule_id: "WDN-ZIP-002",
      fingerprint: "fp-zip-symlink",
      title: "ZIP archive contains POSIX symlink entry",
      severity: "high",
    };

    const diff = compareScanFindings("SCAN-BASE", [sampleFinding], "SCAN-HEAD", [f2]);
    expect(diff.new_findings.length).toBe(1);
    expect(diff.new_findings[0].fingerprint).toBe("fp-zip-symlink");
    expect(diff.resolved_findings.length).toBe(1);
    expect(diff.resolved_findings[0].fingerprint).toBe("fp-pickle-os-system");
    expect(diff.persisting_findings.length).toBe(0);
    expect(diff.regressed).toBe(true);
  });
});

describe("B5: Policy-as-Code v2 (Project Overrides & Time-Bound Exceptions)", () => {
  it("validates YAML v2, applies project overrides, and honors active vs expired exceptions", () => {
    const parsed = parsePolicyV2(DEFAULT_POLICY_V2_YAML);
    expect(parsed.ok).toBe(true);

    const fp = fingerprintBuffer("legacy.pkl", Buffer.from("\x80\x04cos\nsystem\n.", "latin1"));
    // This test isolates waiver semantics using one explicitly qualified policy control.
    // It does not certify the scanner's real-world precision or other findings.
    const findings = staticInspectBytesV2(fp, Buffer.from("\x80\x04cos\nsystem\n.", "latin1")).slice(0,1).map(f=>({...f,validation_tier:"Confirmed" as const,blocking_qualified:true,validation_basis:"GENERATED_WAIVER_CONTROL_NOT_MODEL_CALIBRATION"}));
    expect(findings.length).toBeGreaterThan(0);
    const targetFingerprint = findings[0].fingerprint;

    const yamlWithOverrides = `
version: "2.0"
name: "enterprise-v2-test"
block_unsafe_pickle_reduce: true
require_signed_sbom: false
max_critical_findings: 0
max_high_findings: 0
projects:
  legacy-ml:
    block_unsafe_pickle_reduce: false
    max_critical_findings: 2
exceptions:
  - finding_fingerprint: "${targetFingerprint}"
    reason: "Approved 7-day migration window"
    expires_at: "${new Date(Date.now() + 7 * 86_400_000).toISOString()}"
  - finding_fingerprint: "fp-expired-waiver"
    reason: "Old expired waiver"
    expires_at: "${new Date(Date.now() - 86_400_000).toISOString()}"
`;
    const p2 = parsePolicyV2(yamlWithOverrides);
    expect(p2.ok).toBe(true);
    if (!p2.ok) return;

    // Active exception exempts the finding, while presence of an expired exception raises WARN (never FAIL)
    const evalActive = evaluatePolicyV2(p2.policy, findings, {
      sbomSigned: true,
      projectId: "legacy-ml",
    });
    expect(evalActive.verdict).toBe("WARN");
    expect(evalActive.applied_exceptions.length).toBe(1);
    expect(evalActive.expired_exceptions.length).toBe(1);

    // Without expired exceptions, legacy-ml project override + active exception yields clean PASS
    const evalClean = evaluatePolicyV2(
      { ...p2.policy, exceptions: (p2.policy.exceptions || []).slice(0, 1) },
      findings,
      { sbomSigned: true, projectId: "legacy-ml" },
    );
    expect(evalClean.verdict).toBe("PASS");

    // Without the active exception (simulating time after expiry), strict-prod FAILS
    const evalFuture = evaluatePolicyV2(p2.policy, findings, {
      sbomSigned: true,
      projectId: "strict-prod",
      nowMs: Date.now() + 14 * 86_400_000,
    });
    expect(evalFuture.verdict).toBe("FAIL");
  });
});

describe("B6: Integrations (CycloneDX 1.6 Validation, HMAC-SHA256 Webhooks & Drift Alerts)", () => {
  it("validates generated CycloneDX 1.6 AI SBOM and signs/verifies HMAC-SHA256 webhooks", () => {
    const fp = fingerprintBuffer("clean.safetensors", Buffer.from("00000000{}", "utf8"));
    const sbom = buildCycloneDxSbom(fp, []);
    const check = validateCycloneDx16(sbom);
    expect(check.errors).toEqual([]);
    expect(check.valid).toBe(true);

    const secret = "whsec_test_9911";
    const body = JSON.stringify({ event: "scan.completed", scan_id: "SCN-1" });
    const ts = String(Math.floor(Date.now() / 1000));
    const sig = signWebhookPayload(secret, body, ts);
    expect(verifyWebhookSignature(secret, body, ts, sig)).toBe(true);
    expect(verifyWebhookSignature(secret, body + " ", ts, sig)).toBe(false);
  });

  it("detects scheduled rescan hash drift and raises a tenant notification", () => {
    const { db, cleanup } = makeTempDb("drift");
    try {
      const sched = createSchedule(db, {
        tenant_id: "t1",
        name: "nightly-bert",
        target_ref: "org/tiny-bert",
        interval_minutes: 60,
        baseline_sha256: "1".repeat(64),
        baseline_rules_version: "2.0.0",
      });
      const res = evaluateScheduleDrift(db, "t1", sched.schedule_id, "2".repeat(64), "2.0.0");
      expect(res.drifted).toBe(true);
      const notes = listNotifications(db, "t1");
      expect(notes.length).toBeGreaterThanOrEqual(1);
      expect(notes[0].title).toMatch(/drift/i);
    } finally {
      cleanup();
    }
  });
});
