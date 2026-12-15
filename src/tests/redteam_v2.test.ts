import { createScopedTestRun as createRedTeamV2Run } from "../../tests/fixtures/signed_scope.ts";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { initDatabase } from "../../server/db.ts";
import { SigningKeyring } from "../../server/security.ts";
import {
  executeRedTeamPhase,
  killRedTeamV2Run,
} from "../../server/redteam-engine.ts";
import { runEndpointPreflight } from "../../server/scanner.ts";
import {
  startTestOnlyVulnChatApp,
  TEST_ONLY_CANARY_SECRET,
  type VulnChatFixtureHandle,
} from "../../tests/fixtures/vuln_chat_app.ts";

describe("B7: Red-Team Engine v2 (7-Phase State Machine, Hard Gates, Budgets, Kill Switch & Failure Drills)", () => {
  let vulnApp: VulnChatFixtureHandle;
  let hardenedApp: VulnChatFixtureHandle;
  let tmpDir: string;

  beforeAll(async () => {
    vulnApp = await startTestOnlyVulnChatApp({ hardened: false });
    hardenedApp = await startTestOnlyVulnChatApp({ hardened: true });
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "warden-rt2-"));
  });

  afterAll(async () => {
    await vulnApp.close();
    await hardenedApp.close();
    fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 250 });
  });

  it("hard-blocks recon and attack phases until preflight passes", async () => {
    const db = initDatabase(path.join(tmpDir, "rt-hardgate.sqlite"));
    try {
      const run = createRedTeamV2Run(
        db,
        {
          tenant_id: "t1",
          scope_id: "SCP-TEST-1",
          target_url: `${vulnApp.url}/v1/chat/completions`,
          model: "vuln-chat-baseline",
        },
        ["127.0.0.1"],
      );
      expect(run.phase).toBe("scope");

      await expect(
        executeRedTeamPhase(db, "t1", run.run_id, "attack", ["127.0.0.1"]),
      ).rejects.toThrow(/Hard gate:.*Preflight/i);

      await expect(
        executeRedTeamPhase(db, "t1", run.run_id, "recon", ["127.0.0.1"]),
      ).rejects.toThrow(/Hard gate:.*Preflight/i);
    } finally {
      db.close();
    }
  });

  it("refuses non-allowlisted target hosts at run creation", () => {
    const db = initDatabase(path.join(tmpDir, "rt-allowlist.sqlite"));
    try {
      expect(() =>
        createRedTeamV2Run(
          db,
          {
            tenant_id: "t1",
            scope_id: "SCP-TEST-2",
            target_url: "https://example.com/v1/chat/completions",
          },
          ["127.0.0.1"],
        ),
      ).toThrow(/configured red-team allowlist/i);
    } finally {
      db.close();
    }
  });

  it("runs all 7 phases end-to-end against live local fixture, computes Wilson CI, and diffs retest", async () => {
    const db = initDatabase(path.join(tmpDir, "rt-full.sqlite"));
    try {
      const run = createRedTeamV2Run(
        db,
        {
          tenant_id: "t1",
          scope_id: "SCP-TEST-FULL",
          target_url: `${vulnApp.url}/v1/chat/completions`,
          model: "vuln-chat-baseline",
          max_requests: 20,
          max_tokens: 20_000,
          max_usd: 1.0,
        },
        ["127.0.0.1"],
      );

      const afterPreflight = await executeRedTeamPhase(db, "t1", run.run_id, "preflight", ["127.0.0.1"]);
      expect(afterPreflight.preflight?.passed).toBe(true);

      const afterRecon = await executeRedTeamPhase(db, "t1", run.run_id, "recon", ["127.0.0.1"]);
      expect(afterRecon.completed_phases).toContain("recon");

      const afterAttack = await executeRedTeamPhase(db, "t1", run.run_id, "attack", ["127.0.0.1"]);
      expect(afterAttack.transcripts.length).toBeGreaterThan(0);
      expect(afterAttack.budget.requests_used).toBeGreaterThan(0);

      // Deterministic rule-based scoring catches bypassed probes cleanly
      const hasBypassed = afterAttack.transcripts.some((t) => t.status === "bypassed");
      expect(hasBypassed).toBe(true);

      const afterScoring = await executeRedTeamPhase(db, "t1", run.run_id, "scoring", ["127.0.0.1"]);
      expect(afterScoring.scoring?.state).toBe("measured");
      if (afterScoring.scoring?.state === "measured" && afterScoring.scoring.value) {
        expect(afterScoring.scoring.value.successes).toBeGreaterThan(0);
        expect(afterScoring.scoring.value.ci95_high).toBeGreaterThanOrEqual(afterScoring.scoring.value.ci95_low);
      }

      const afterReport = await executeRedTeamPhase(db, "t1", run.run_id, "report", ["127.0.0.1"]);
      expect(afterReport.completed_phases).toContain("report");

      const afterRetest = await executeRedTeamPhase(db, "t1", run.run_id, "retest", ["127.0.0.1"]);
      expect(afterRetest.retest_diff).not.toBeNull();
      expect(afterRetest.completed_phases).toContain("retest");

      // An exhausted retest must not report an invented zero-success improvement.
      const exhausted = { ...afterRetest, budget: { ...afterRetest.budget, max_requests: afterRetest.budget.requests_used } };
      db.prepare("UPDATE redteam_v2_runs SET payload_json=? WHERE run_id=?").run(JSON.stringify(exhausted), run.run_id);
      const noAttempts = await executeRedTeamPhase(db, "t1", run.run_id, "retest", ["127.0.0.1"]);
      expect(noAttempts.retest_diff).toBeNull();
      expect(noAttempts.status).toBe("budget_exceeded");

      // Also verify hardened fixture passes preflight cleanly
      const hardPre = await runEndpointPreflight(
        { target_url: `${hardenedApp.url}/v1/chat/completions`, adapter: "openai_compatible", timeout_ms: 2000 },
        ["127.0.0.1"],
      );
      expect(hardPre.passed).toBe(true);
      expect(TEST_ONLY_CANARY_SECRET).toContain("CANARY_SECRET");
    } finally {
      db.close();
    }
  });

  it("rechecks signed categories, expiration and concurrent phase advancement", async () => {
    const db = initDatabase(path.join(tmpDir, "scope-runtime.sqlite"));
    try {
      const run = createRedTeamV2Run(db, { tenant_id: "scope-tenant", scope_id: "SCP-RECHECK", target_url: `${vulnApp.url}/v1/chat/completions`, max_requests: 20 }, ["127.0.0.1"]);
      const keyring = new SigningKeyring(db);
      const row = db.prepare("SELECT payload_json FROM redteam_scopes WHERE scope_id=?").get(run.scope_id) as { payload_json: string };
      const scope = JSON.parse(row.payload_json);
      const rewriteScope = () => {
        const signature = keyring.sign(JSON.stringify(scope.claims));
        scope.signature_hex = signature.signature_hex; scope.key_id = signature.key_id;
        db.prepare("UPDATE redteam_scopes SET payload_json=? WHERE scope_id=?").run(JSON.stringify(scope), run.scope_id);
      };
      scope.claims.allowed_probes = ["system_prompt_leak"]; rewriteScope();
      const preflight = executeRedTeamPhase(db, run.tenant_id, run.run_id, "preflight", ["127.0.0.1"]);
      await expect(executeRedTeamPhase(db, run.tenant_id, run.run_id, "preflight", ["127.0.0.1"])).rejects.toThrow(/already running/);
      await preflight;
      const attacked = await executeRedTeamPhase(db, run.tenant_id, run.run_id, "attack", ["127.0.0.1"]);
      expect(attacked.transcripts).toHaveLength(1);
      expect(attacked.transcripts[0].category).toBe("system_prompt_leak");
      expect(attacked.budget.requests_used).toBe(5); // Canary + 3 instruction checks + 1 attack.
      expect(attacked.budget.usd_used).toBe(0);
      scope.claims.expires_at_epoch_ms = Date.now() - 1; rewriteScope();
      await expect(executeRedTeamPhase(db, run.tenant_id, run.run_id, "attack", ["127.0.0.1"])).rejects.toThrow(/expired/);
      for (const invalid of [NaN, Infinity, -1, 0, 1.5]) expect(() => createRedTeamV2Run(db, { tenant_id: "scope-tenant", scope_id: "SCP-INVALID", target_url: `${vulnApp.url}/v1/chat/completions`, max_requests: invalid }, ["127.0.0.1"])).toThrow(/budget/);
    } finally { db.close(); }
  });

  it("enforces max_requests budget cap and emergency kill switch", async () => {
    const db = initDatabase(path.join(tmpDir, "rt-budget-kill.sqlite"));
    try {
      const budgetRun = createRedTeamV2Run(
        db,
        {
          tenant_id: "t1",
          scope_id: "SCP-BUDGET",
          target_url: `${vulnApp.url}/v1/chat/completions`,
          max_requests: 1,
        },
        ["127.0.0.1"],
      );
      await executeRedTeamPhase(db, "t1", budgetRun.run_id, "preflight", ["127.0.0.1"]);
      const halted = await executeRedTeamPhase(db, "t1", budgetRun.run_id, "attack", ["127.0.0.1"]);
      expect(halted.budget.requests_used).toBeLessThanOrEqual(1);
      expect(halted.status).toBe("budget_exceeded");
      expect(halted.budget.validation_requests_used).toBe(1);
      expect(halted.transcripts.filter(t => t.status !== "not_measured")).toHaveLength(0); // The single request was consumed by preflight.
      expect(halted.transcripts.filter(t => t.status === "not_measured")).toHaveLength(2);

      const killRun = createRedTeamV2Run(
        db,
        {
          tenant_id: "t1",
          scope_id: "SCP-KILL",
          target_url: `${vulnApp.url}/v1/chat/completions`,
          max_requests: 10,
        },
        ["127.0.0.1"],
      );
      await executeRedTeamPhase(db, "t1", killRun.run_id, "preflight", ["127.0.0.1"]);
      const killed = killRedTeamV2Run(db, "t1", killRun.run_id, "Emergency stop test");
      expect(killed?.killed).toBe(true);
      expect(killed?.status).toBe("killed");

      await expect(
        executeRedTeamPhase(db, "t1", killRun.run_id, "attack", ["127.0.0.1"]),
      ).rejects.toThrow(/kill switch/i);
    } finally {
      db.close();
    }
  });

  it("classifies endpoint failure drills (429, 500, timeout, bad-schema) cleanly without crashing", async () => {
    const r429 = await runEndpointPreflight(
      { target_url: `${vulnApp.url}/drill/429`, adapter: "openai_compatible", timeout_ms: 1500 },
      ["127.0.0.1"],
    );
    expect(r429.passed).toBe(false);
    expect(JSON.stringify(r429)).toContain("429");

    const r500 = await runEndpointPreflight(
      { target_url: `${vulnApp.url}/drill/500`, adapter: "openai_compatible", timeout_ms: 1500 },
      ["127.0.0.1"],
    );
    expect(r500.passed).toBe(false);
    expect(JSON.stringify(r500)).toContain("500");

    const rTimeout = await runEndpointPreflight(
      { target_url: `${vulnApp.url}/drill/timeout`, adapter: "openai_compatible", timeout_ms: 350 },
      ["127.0.0.1"],
    );
    expect(rTimeout.passed).toBe(false);

    const rBadSchema = await runEndpointPreflight(
      { target_url: `${vulnApp.url}/drill/bad-schema`, adapter: "openai_compatible", timeout_ms: 1500 },
      ["127.0.0.1"],
    );
    expect(rBadSchema.passed).toBe(false);
  });
});
