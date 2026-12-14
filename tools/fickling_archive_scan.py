"""Bounded static Fickling analysis of pickle members in a PyTorch ZIP container."""
from __future__ import annotations

import argparse
import io
import json
import sys
import zipfile
from pathlib import Path

from no_model_load_guard import install_no_model_load_guard

install_no_model_load_guard()
from fickling.analysis import check_safety, Severity  # noqa: E402
from fickling.fickle import StackedPickle  # noqa: E402


def inspect_archive(file_path: str) -> dict:
    reports = []
    consumed = 0
    worst = Severity.LIKELY_SAFE
    with zipfile.ZipFile(file_path) as archive:
        members = archive.infolist()
        if len(members) > 4096:
            raise ValueError("Archive directory exceeds the 4096-member inspection bound")
        pickles = [item for item in members if not item.is_dir() and item.filename.lower().endswith((".pkl", ".pickle"))]
        if not pickles:
            raise ValueError("No statically identifiable pickle members in the archive")
        if len(pickles) > 64:
            raise ValueError("Archive exceeds the 64-pickle-member inspection bound")
        for item in pickles:
            if item.flag_bits & 1:
                raise ValueError("Encrypted pickle member cannot be inspected")
            consumed += item.file_size
            if consumed > 16 * 1024 * 1024:
                raise ValueError("Uncompressed pickle members exceed the 16 MiB inspection bound")
            # Nothing is extracted to disk or deserialized. Tensor-storage members are not read.
            raw = archive.read(item)
            stack = StackedPickle.load(io.BytesIO(raw), fail_on_decode_error=True)
            if not len(stack):
                raise ValueError("Empty pickle member cannot receive a clean verdict")
            for pickle in stack:
                result = check_safety(pickle)
                if result.severity > worst:
                    worst = result.severity
                reports.append({"member": item.filename, **result.to_dict()})
    return {"severity": worst.name, "pickle_bytes_inspected": consumed, "members": reports,
            "coverage": "Static pickle members only; tensor-storage payloads were not interpreted"}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--json-output", required=True)
    parser.add_argument("file")
    args = parser.parse_args()
    try:
        report = inspect_archive(args.file)
        Path(args.json_output).write_text(json.dumps(report), encoding="utf-8")
        print(json.dumps(report))
        return 0 if report["severity"] == "LIKELY_SAFE" else 1
    except Exception as error:
        print(f"Static archive inspection failed: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
