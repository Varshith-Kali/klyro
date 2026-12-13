import fs from "node:fs";
import path from "node:path";

export function getRunLocation() {
  return process.env.PLATFORM_EVIDENCE_MODE === "CLOUD_RUN" ? "CLOUD_RUN" : "LOCAL_RUN";
}

export function getEvidenceOutputDirectory(rootDir) {
  const explicit = process.env.PLATFORM_EVIDENCE_DIR;
  const outDir = explicit
    ? path.resolve(rootDir, explicit)
    : getRunLocation() === "CLOUD_RUN"
      ? path.join(rootDir, "evidence", "cloud-runs")
      : path.join(
          rootDir,
          "evidence",
          "runs",
          process.env.PLATFORM_RUN_ID || `${new Date().toISOString().replace(/[:.]/g, "-")}-${process.pid}`,
        );
  fs.mkdirSync(outDir, { recursive: true });
  return outDir;
}
