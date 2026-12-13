import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { cleanupExpiredPlatformCache, getDiskStatus, reserveScratchBytes, DiskGuardError } from "../../server/disk-guard.ts";

const originalQuota = process.env.KLYRO_SCRATCH_QUOTA_BYTES;
const originalMinimumFree = process.env.KLYRO_MIN_FREE_DISK_BYTES;
afterEach(() => {
  if (originalQuota === undefined) delete process.env.KLYRO_SCRATCH_QUOTA_BYTES;
  else process.env.KLYRO_SCRATCH_QUOTA_BYTES = originalQuota;
  if (originalMinimumFree === undefined) delete process.env.KLYRO_MIN_FREE_DISK_BYTES;
  else process.env.KLYRO_MIN_FREE_DISK_BYTES = originalMinimumFree;
});

describe("platform disk guard", () => {
  it("reports live filesystem capacity and scratch quota", () => {
    const snapshot = getDiskStatus();
    expect(snapshot.free_bytes).toBeGreaterThan(0);
    expect(snapshot.total_bytes).toBeGreaterThan(snapshot.free_bytes!);
    expect(snapshot.scratch_quota_bytes).toBeGreaterThan(0);
    expect(snapshot.checked_at).toBeTruthy();
  });

  it("reserves scratch atomically and refuses operations over the quota", () => {
    process.env.KLYRO_SCRATCH_QUOTA_BYTES = "1024";
    process.env.KLYRO_MIN_FREE_DISK_BYTES = "0";
    const scratch = path.join(os.tmpdir(), "klyro-hf-cache-test-quota");
    const release = reserveScratchBytes(scratch, 800);
    try {
      try {
        reserveScratchBytes(scratch, 300);
        throw new Error("Expected disk guard to refuse over-quota reservation");
      } catch (error) {
        expect(error).toMatchObject({ code: "SCRATCH_QUOTA_EXCEEDED" });
      }
    } finally {
      release();
    }
  });

  it("fails closed when filesystem capacity cannot preserve the configured watermark", () => {
    const live = getDiskStatus();
    process.env.KLYRO_MIN_FREE_DISK_BYTES = String((live.total_bytes || 0) + 1);
    try {
      reserveScratchBytes(path.join(os.tmpdir(), "klyro-hf-cache-test-watermark"), 0);
      throw new Error("Expected disk guard to refuse below the free-space watermark");
    } catch (error) {
      expect(error).toMatchObject({ code: "LOW_FREE_SPACE" });
    }
  });

  it("cleans only expired children under an OS-temp platform cache root", () => {
    const root = fs.mkdtempSync(path.join(os.tmpdir(), "klyro-hf-cache-test-cleanup-"));
    const entry = path.join(root, "expired.cache");
    fs.writeFileSync(entry, Buffer.from("small cache record"));
    const old = new Date(Date.now() - 10 * 24 * 60 * 60 * 1000);
    fs.utimesSync(entry, old, old);
    try {
      expect(cleanupExpiredPlatformCache(root, 7)).toEqual({ removed_entries: 1, removed_bytes: 18 });
      expect(fs.existsSync(entry)).toBe(false);
    } finally {
      if (fs.existsSync(root)) fs.rmSync(root, { recursive: true, force: true });
    }
    expect(() => cleanupExpiredPlatformCache(path.join(os.tmpdir(), "not-platform-cache"))).toThrow(DiskGuardError);
  });
});
