"""Probe trusted installed analysis source without importing Torch or a model."""
import hashlib
import base64
import ast
import importlib.metadata
import json
import pathlib
import sys

try:
    distribution = importlib.metadata.distribution("torch")
    if distribution.version != "2.16.0+cpu":
        raise ValueError("Expected hash-locked CPU analysis runtime torch 2.16.0+cpu")
    relative = pathlib.Path("torch") / "_utils.py"
    source = distribution.locate_file(relative)
    raw = source.read_bytes()
    if not raw or len(raw) > 1024 * 1024:
        raise ValueError("Trusted Torch callable source missing or outside byte bound")
    entry = next((entry for entry in distribution.files or [] if str(entry).replace("\\", "/") == "torch/_utils.py"), None)
    if not entry or not entry.hash or entry.hash.mode != "sha256" or entry.hash.value != base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode().rstrip("="):
        raise ValueError("Installed Torch source differs from its reviewed-wheel RECORD")
    tree = ast.parse(raw)
    if not any(isinstance(node, ast.FunctionDef) and node.name == "_rebuild_tensor_v2" for node in tree.body):
        raise ValueError("Expected trusted tensor reconstruction callable source missing")
    print(json.dumps({"status": "AVAILABLE_ANALYSIS_SOURCE", "version": distribution.version,
                      "source_sha256": hashlib.sha256(raw).hexdigest(), "bytes": len(raw),
                      "scope": "SCANNER_ANALYSIS_RUNTIME_NOT_MODEL_PUBLISHER_ATTESTATION",
                      "framework_imported": "torch" in sys.modules, "model_loaded": False}))
except Exception as error:
    print(json.dumps({"status": "UNAVAILABLE", "reason": type(error).__name__ + ": " + str(error)}))
    sys.exit(1)
