import fs from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";

/**
 * Batch Execution Guard (Workstream 1.1)
 *
 * Root cause of ModelAudit 50-hard-link directory hang on Windows:
 * Passing a directory with many hard links / symlinks / junction loops directly
 * to `modelaudit scan <dir>` causes unbounded directory walking, repeated cache
 * lock contention across aliased NTFS file IDs, and an un-timed-out idle hang.
 *
 * Mitigation:
 * 1. Walk directory safely without following symlinks/junctions (`lstatSync`) and
 *    cap max entries & recursion depth.
 * 2. Deduplicate hard-linked aliases via `(dev, ino)` file identity so each
 *    underlying inode is scanned once and its result is fanned back out.
 * 3. Execute per-item in isolation with bounded concurrency, hard per-item
 *    timeout, AbortSignal propagation, and partial-result preservation so no
 *    single stuck item can ever hang a batch pipeline.
 */

export interface BatchItemInput {
  path: string;
  inodeKey: string;
  sizeBytes: number;
}

export interface BatchItemResult<T> {
  path: string;
  inodeKey: string;
  deduplicated_from: string | null;
  status: "ok" | "timed_out" | "error" | "skipped_symlink" | "cancelled";
  duration_ms: number;
  result?: T;
  error?: string;
}

export interface BatchRunSummary<T> {
  total_discovered: number;
  unique_inodes_scanned: number;
  deduplicated_aliases: number;
  skipped_symlinks: number;
  succeeded: number;
  timed_out: number;
  errored: number;
  cancelled: number;
  total_duration_ms: number;
  items: Array<BatchItemResult<T>>;
}

export function discoverSafeBatchFiles(
  rootDir: string,
  opts: { maxFiles?: number; maxDepth?: number } = {},
): { files: BatchItemInput[]; skippedSymlinks: string[] } {
  const maxFiles = opts.maxFiles ?? 5000;
  const maxDepth = opts.maxDepth ?? 12;
  const files: BatchItemInput[] = [];
  const skippedSymlinks: string[] = [];
  const visitedDirs = new Set<string>();

  const walk = (dir: string, depth: number) => {
    if (depth > maxDepth || files.length >= maxFiles) return;
    let st: fs.Stats;
    try {
      st = fs.lstatSync(dir);
    } catch {
      return;
    }
    if (st.isSymbolicLink()) {
      skippedSymlinks.push(dir);
      return;
    }
    const dirKey = `${st.dev}:${st.ino}`;
    if (visitedDirs.has(dirKey)) return;
    visitedDirs.add(dirKey);

    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (files.length >= maxFiles) break;
      const full = path.join(dir, entry.name);
      let est: fs.Stats;
      try {
        est = fs.lstatSync(full);
      } catch {
        continue;
      }
      if (est.isSymbolicLink()) {
        skippedSymlinks.push(full);
        continue;
      }
      if (est.isDirectory()) {
        walk(full, depth + 1);
      } else if (est.isFile()) {
        files.push({
          path: full,
          inodeKey: est.ino > 0 ? `${est.dev}:${est.ino}` : full,
          sizeBytes: est.size,
        });
      }
    }
  };

  walk(path.resolve(rootDir), 0);
  return { files, skippedSymlinks };
}

export async function runIsolatedBatch<T>(
  files: BatchItemInput[],
  skippedSymlinks: string[],
  runner: (item: BatchItemInput, signal: AbortSignal) => Promise<T>,
  opts: {
    concurrency?: number;
    perItemTimeoutMs?: number;
    signal?: AbortSignal;
  } = {},
): Promise<BatchRunSummary<T>> {
  const started = performance.now();
  const concurrency = Math.max(1, opts.concurrency ?? 4);
  const perItemTimeoutMs = Math.max(25, opts.perItemTimeoutMs ?? 15_000);

  // Group aliases by inode so hard links (like the 50-hard-link NTFS benchmark) scan once
  const primaryByInode = new Map<string, BatchItemInput>();
  const aliasesByInode = new Map<string, BatchItemInput[]>();
  for (const f of files) {
    if (!primaryByInode.has(f.inodeKey)) {
      primaryByInode.set(f.inodeKey, f);
      aliasesByInode.set(f.inodeKey, []);
    } else {
      aliasesByInode.get(f.inodeKey)!.push(f);
    }
  }

  const primaries = Array.from(primaryByInode.values());
  const resultsByInode = new Map<string, BatchItemResult<T>>();
  let cursor = 0;

  const worker = async () => {
    while (cursor < primaries.length) {
      const idx = cursor++;
      const item = primaries[idx];
      if (opts.signal?.aborted) {
        resultsByInode.set(item.inodeKey, {
          path: item.path,
          inodeKey: item.inodeKey,
          deduplicated_from: null,
          status: "cancelled",
          duration_ms: 0,
          error: "Batch cancelled via AbortSignal",
        });
        continue;
      }

      const itemStart = performance.now();
      const ctrl = new AbortController();
      let didTimeout = false;
      const onParentAbort = () => ctrl.abort();
      opts.signal?.addEventListener("abort", onParentAbort, { once: true });
      const timer = setTimeout(() => {
        didTimeout = true;
        ctrl.abort();
      }, perItemTimeoutMs);

      try {
        const value = await new Promise<T>((resolve, reject) => {
          ctrl.signal.addEventListener(
            "abort",
            () => reject(new Error(didTimeout ? `Item timed out after ${perItemTimeoutMs} ms` : "Cancelled")),
            { once: true },
          );
          runner(item, ctrl.signal).then(resolve, reject);
        });
        resultsByInode.set(item.inodeKey, {
          path: item.path,
          inodeKey: item.inodeKey,
          deduplicated_from: null,
          status: "ok",
          duration_ms: Math.round((performance.now() - itemStart) * 1000) / 1000,
          result: value,
        });
      } catch (err) {
        resultsByInode.set(item.inodeKey, {
          path: item.path,
          inodeKey: item.inodeKey,
          deduplicated_from: null,
          status: didTimeout ? "timed_out" : opts.signal?.aborted ? "cancelled" : "error",
          duration_ms: Math.round((performance.now() - itemStart) * 1000) / 1000,
          error: err instanceof Error ? err.message : String(err),
        });
      } finally {
        clearTimeout(timer);
        opts.signal?.removeEventListener("abort", onParentAbort);
      }
    }
  };

  await Promise.all(Array.from({ length: Math.min(concurrency, Math.max(1, primaries.length)) }, () => worker()));

  const finalItems: Array<BatchItemResult<T>> = [];
  for (const link of skippedSymlinks) {
    finalItems.push({
      path: link,
      inodeKey: link,
      deduplicated_from: null,
      status: "skipped_symlink",
      duration_ms: 0,
      error: "Symbolic link or junction skipped for cycle/escape safety",
    });
  }

  let deduplicatedAliases = 0;
  for (const primary of primaries) {
    const res = resultsByInode.get(primary.inodeKey)!;
    finalItems.push(res);
    for (const alias of aliasesByInode.get(primary.inodeKey) || []) {
      deduplicatedAliases++;
      finalItems.push({
        ...res,
        path: alias.path,
        deduplicated_from: primary.path,
        duration_ms: 0,
      });
    }
  }

  return {
    total_discovered: files.length + skippedSymlinks.length,
    unique_inodes_scanned: primaries.length,
    deduplicated_aliases: deduplicatedAliases,
    skipped_symlinks: skippedSymlinks.length,
    succeeded: finalItems.filter((i) => i.status === "ok").length,
    timed_out: finalItems.filter((i) => i.status === "timed_out").length,
    errored: finalItems.filter((i) => i.status === "error").length,
    cancelled: finalItems.filter((i) => i.status === "cancelled").length,
    total_duration_ms: Math.round((performance.now() - started) * 1000) / 1000,
    items: finalItems,
  };
}
