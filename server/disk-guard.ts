import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type DiskGuardCode = "SCRATCH_QUOTA_EXCEEDED" | "LOW_FREE_SPACE" | "DISK_STATUS_UNAVAILABLE";

export class DiskGuardError extends Error {
  constructor(readonly code: DiskGuardCode, message: string) {
    super(message);
    this.name = "DiskGuardError";
  }
}

export interface DiskStatus {
  status: "ok" | "low_free_space" | "scratch_quota_exceeded" | "unknown";
  path: string;
  free_bytes: number | null;
  total_bytes: number | null;
  scratch_quota_bytes: number;
  scratch_used_bytes: number;
  scratch_reserved_bytes: number;
  minimum_free_bytes: number;
  checked_at: string;
}

const DEFAULT_SCRATCH_QUOTA_BYTES = 256 * 1024 * 1024;
const DEFAULT_MINIMUM_FREE_BYTES = 2 * 1024 * 1024 * 1024;
const DEFAULT_CACHE_TTL_DAYS = 7;
const reservations = new Map<string, number>();

function envBytes(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value >= 0 ? value : fallback;
}

export function platformScratchDir(): string {
  return path.join(os.tmpdir(), "klyro-hf-cache");
}

function directorySizeBytes(directory: string): number {
  if (!fs.existsSync(directory)) return 0;
  let total = 0;
  const stack = [directory];
  while (stack.length) {
    const current = stack.pop()!;
    let entries: fs.Dirent[];
    try { entries = fs.readdirSync(current, { withFileTypes: true }); } catch { continue; }
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      const full = path.join(current, entry.name);
      try {
        if (entry.isDirectory()) stack.push(full);
        else if (entry.isFile()) total += fs.statSync(full).size;
      } catch { /* Concurrent cache eviction; the next snapshot will reconcile. */ }
    }
  }
  return total;
}

export function getDiskStatus(scratchDir = platformScratchDir()): DiskStatus {
  const scratchQuota = envBytes("KLYRO_SCRATCH_QUOTA_BYTES", DEFAULT_SCRATCH_QUOTA_BYTES);
  const minimumFree = envBytes("KLYRO_MIN_FREE_DISK_BYTES", DEFAULT_MINIMUM_FREE_BYTES);
  const scratchUsed = directorySizeBytes(scratchDir);
  const scratchReserved = reservations.get(path.resolve(scratchDir)) || 0;
  let freeBytes: number | null = null;
  let totalBytes: number | null = null;
  let status: DiskStatus["status"] = "unknown";
  try {
    let parent = path.resolve(scratchDir);
    while (!fs.existsSync(parent) && path.dirname(parent) !== parent) parent = path.dirname(parent);
    const stats = fs.statfsSync(parent);
    freeBytes = Number(stats.bavail) * Number(stats.bsize);
    totalBytes = Number(stats.blocks) * Number(stats.bsize);
    status = freeBytes < minimumFree ? "low_free_space" : "ok";
  } catch {
    status = "unknown";
  }
  if (scratchUsed + scratchReserved >= scratchQuota) status = "scratch_quota_exceeded";
  return {
    status,
    path: scratchDir,
    free_bytes: Number.isFinite(freeBytes) ? freeBytes : null,
    total_bytes: Number.isFinite(totalBytes) ? totalBytes : null,
    scratch_quota_bytes: scratchQuota,
    scratch_used_bytes: scratchUsed,
    scratch_reserved_bytes: scratchReserved,
    minimum_free_bytes: minimumFree,
    checked_at: new Date().toISOString(),
  };
}

export function reserveScratchBytes(scratchDir: string, requestedBytes: number): () => void {
  if (!Number.isSafeInteger(requestedBytes) || requestedBytes < 0) {
    throw new DiskGuardError("SCRATCH_QUOTA_EXCEEDED", "Requested scratch bytes must be a non-negative safe integer.");
  }
  const resolved = path.resolve(scratchDir);
  const before = getDiskStatus(resolved);
  if (before.status === "unknown" || before.free_bytes === null) {
    throw new DiskGuardError("DISK_STATUS_UNAVAILABLE", "Disk free space could not be measured; refusing download or extraction.");
  }
  if (before.scratch_used_bytes + before.scratch_reserved_bytes + requestedBytes > before.scratch_quota_bytes) {
    throw new DiskGuardError("SCRATCH_QUOTA_EXCEEDED", "Requested operation exceeds the configured scratch quota.");
  }
  if (before.free_bytes - requestedBytes < before.minimum_free_bytes) {
    throw new DiskGuardError("LOW_FREE_SPACE", "Requested operation would cross the configured free-space watermark.");
  }
  reservations.set(resolved, before.scratch_reserved_bytes + requestedBytes);
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const current = reservations.get(resolved) || 0;
    const next = Math.max(0, current - requestedBytes);
    if (next === 0) reservations.delete(resolved);
    else reservations.set(resolved, next);
  };
}

/** Remove only expired children of a platform-owned cache directory under the OS temp root. */
export function cleanupExpiredPlatformCache(
  scratchDir = platformScratchDir(),
  maxAgeDays = envBytes("KLYRO_CACHE_TTL_DAYS", DEFAULT_CACHE_TTL_DAYS),
  nowMs = Date.now(),
): { removed_entries: number; removed_bytes: number } {
  const resolved = path.resolve(scratchDir);
  const tempRoot = path.resolve(os.tmpdir()) + path.sep;
  if (!resolved.startsWith(tempRoot) || !path.basename(resolved).startsWith("klyro-hf-cache")) {
    throw new DiskGuardError("DISK_STATUS_UNAVAILABLE", "Refusing cache cleanup outside the platform-owned OS temp cache.");
  }
  if (!fs.existsSync(resolved)) return { removed_entries: 0, removed_bytes: 0 };
  const cutoff = nowMs - maxAgeDays * 24 * 60 * 60 * 1000;
  let removedEntries = 0;
  let removedBytes = 0;
  for (const entry of fs.readdirSync(resolved, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const full = path.join(resolved, entry.name);
    let stat: fs.Stats;
    try { stat = fs.statSync(full); } catch { continue; }
    if (stat.mtimeMs >= cutoff) continue;
    if (entry.isDirectory()) removedBytes += directorySizeBytes(full);
    else if (entry.isFile()) removedBytes += stat.size;
    else continue;
    fs.rmSync(full, { recursive: entry.isDirectory(), force: true, maxRetries: 2, retryDelay: 100 });
    removedEntries++;
  }
  return { removed_entries: removedEntries, removed_bytes: removedBytes };
}
