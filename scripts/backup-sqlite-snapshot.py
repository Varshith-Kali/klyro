#!/usr/bin/env python3
"""Create a consistent, read-only SQLite backup using SQLite's online backup API."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--destination", required=True)
    args = parser.parse_args()
    source_path = Path(args.source).resolve(strict=True)
    destination = Path(args.destination).resolve()
    if destination.exists():
        raise SystemExit(f"Refusing to overwrite existing backup: {destination}")
    if source_path == destination:
        raise SystemExit("Source and destination must differ")

    destination.parent.mkdir(parents=True, exist_ok=True)
    source_uri = source_path.as_uri() + "?mode=ro"
    source = sqlite3.connect(source_uri, uri=True, timeout=10)
    target = sqlite3.connect(destination, timeout=10)
    try:
        source.execute("PRAGMA query_only=ON")
        source.backup(target, pages=256, sleep=0.05)
        target.commit()
        integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
        if integrity != "ok":
            raise RuntimeError(f"Backup integrity_check failed: {integrity}")
        tables = target.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name NOT LIKE 'sqlite_%' ORDER BY name"
        ).fetchall()
        row_counts = {}
        for (table,) in tables:
            quoted = '"' + table.replace('"', '""') + '"'
            row_counts[table] = target.execute(f"SELECT COUNT(*) FROM {quoted}").fetchone()[0]
    finally:
        target.close()
        source.close()

    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    result = {
        "evidence_class": "REAL_TOOL",
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": platform.node(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "sqlite": sqlite3.sqlite_version,
        "source": str(source_path),
        "destination": str(destination),
        "backup_size_bytes": destination.stat().st_size,
        "backup_sha256": digest,
        "integrity_check": integrity,
        "table_row_counts": row_counts,
        "exit_code": 0,
    }
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as error:
        print(f"BACKUP_FAILURE={type(error).__name__}: {error}", file=sys.stderr)
        raise
