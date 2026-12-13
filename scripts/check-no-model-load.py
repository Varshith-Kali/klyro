#!/usr/bin/env python3
"""AST-based guard against loading scanner-input models in repository Python."""

from __future__ import annotations

import ast
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ALLOWLIST_PATH = ROOT / "security" / "no-model-load-allowlist.json"
SKIP_DIRS = {
    ".git", ".git-sha1-backup", ".githooks", ".venv", ".venvs", ".tools", ".uv-cache",
    ".aistudio", ".chen", "node_modules", "evidence", "dist", "dist-release", "coverage",
    "target", "crates", "data", "__pycache__",
}
BLOCKED_IMPORTS = {"torch", "tensorflow", "keras", "transformers", "onnxruntime", "joblib"}


def dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = dotted(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def scan_file(path: Path) -> list[dict[str, object]]:
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(path))
    aliases: dict[str, str] = {}
    violations: list[dict[str, object]] = []

    def record(node: ast.AST, rule: str) -> None:
        violations.append({"path": path.relative_to(ROOT).as_posix(), "line": getattr(node, "lineno", 0), "rule": rule})

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                root = item.name.split(".", 1)[0]
                alias = item.asname or root
                aliases[alias] = item.name if item.asname else root
                if root in BLOCKED_IMPORTS:
                    record(node, f"import:{root}")
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").lstrip(".")
            root = module.split(".", 1)[0]
            if root in BLOCKED_IMPORTS:
                record(node, f"import:{root}")
            for item in node.names:
                alias = item.asname or item.name
                aliases[alias] = f"{module}.{item.name}" if module else item.name

    def canonical_call_name(func: ast.AST) -> str:
        name = dotted(func)
        head, dot, tail = name.partition(".")
        return f"{aliases.get(head, head)}{dot}{tail}"

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = canonical_call_name(node.func)
        rule = None
        if name in {"pickle.load", "pickle.loads", "_pickle.load", "_pickle.loads"}:
            rule = name
        elif name in {"pickle.Unpickler", "_pickle.Unpickler"}:
            rule = "pickle.Unpickler"
        elif name == "joblib.load":
            rule = name
        elif name == "numpy.load" or name == "np.load":
            rule = "numpy.load"
        elif name in {
            "torch.load",
            "torch.jit.load",
            "keras.models.load_model",
            "tensorflow.keras.models.load_model",
            "tf.keras.models.load_model",
            "tensorflow.saved_model.load",
            "tf.saved_model.load",
            "onnxruntime.InferenceSession",
            "ort.InferenceSession",
            "safetensors.torch.load",
            "safetensors.torch.load_file",
            "safetensors.numpy.load",
            "safetensors.numpy.load_file",
            "onnx.load",
            "pandas.read_pickle",
        }:
            rule = name
        elif isinstance(node.func, ast.Attribute) and node.func.attr == "from_pretrained":
            rule = "from_pretrained"
        elif name == "importlib.import_module" and node.args and isinstance(node.args[0], ast.Constant):
            module = str(node.args[0].value).split(".", 1)[0]
            if module in BLOCKED_IMPORTS:
                rule = f"importlib.import_module:{module}"
        if rule:
            record(node, rule)

    return violations


def main() -> int:
    policy = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    if policy.get("schema_version") != "1.0.0" or not isinstance(policy.get("allowlist"), list):
        raise SystemExit("Invalid no-model-load allowlist schema")
    allowed: dict[tuple[str, str], str] = {}
    for entry in policy["allowlist"]:
        rel = str(entry.get("path", ""))
        reason = str(entry.get("reason", "")).strip()
        rules = entry.get("rules")
        if not rel or not reason or not isinstance(rules, list) or not rules:
            raise SystemExit(f"Invalid allowlist entry: {entry!r}")
        if not (ROOT / rel).is_file():
            raise SystemExit(f"Allowlist path does not exist: {rel}")
        for rule in rules:
            key = (rel, str(rule))
            if key in allowed:
                raise SystemExit(f"Duplicate allowlist entry: {key}")
            allowed[key] = reason

    scanned = 0
    violations: list[dict[str, object]] = []
    allowed_hits: set[tuple[str, str]] = set()
    for directory, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for filename in filenames:
            if not filename.endswith(".py"):
                continue
            path = Path(directory) / filename
            scanned += 1
            for finding in scan_file(path):
                key = (str(finding["path"]), str(finding["rule"]))
                if key in allowed:
                    allowed_hits.add(key)
                else:
                    violations.append(finding)
    stale = sorted(f"{p}:{r}" for p, r in allowed if (p, r) not in allowed_hits)
    result = {
        "status": "FAIL" if violations or stale else "PASS",
        "python_files_scanned": scanned,
        "blocked_loader_findings": violations,
        "reviewed_test_allowlist_hits": len(allowed_hits),
        "stale_allowlist_entries": stale,
    }
    print(json.dumps(result, indent=2))
    return 1 if violations or stale else 0


if __name__ == "__main__":
    raise SystemExit(main())
