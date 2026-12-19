"""Static-only upstream Picklescan adapter. Original metadata/serialization only.

No model runtime, pickle.load or dynamic payload execution. Scanner exceptions and
zero-input reports are incomplete; an upstream suspicious global is a review signal.
"""
import importlib.metadata
import json
import sys
import io
import pickletools
from no_model_load_guard import install_no_model_load_guard

install_no_model_load_guard()
from picklescan.scanner import scan_file_path, SafetyLevel

try:
    result = scan_file_path(sys.argv[1], strict=True)
    parse_error = None
    with open(sys.argv[1], "rb") as source:
        raw = source.read(32 * 1024 * 1024 + 1)
    if len(raw) > 32 * 1024 * 1024:
        parse_error = "Static adapter operand-validation byte bound exceeded"
    elif not raw.startswith(b"PK") and (raw[:1] == b"\x80" or sys.argv[1].lower().endswith((".pkl", ".pickle", ".dill"))):
        try:
            stream = io.BytesIO(raw)
            count = 0
            while stream.tell() < len(raw):
                for opcode, argument, position in pickletools.genops(stream):
                    count += 1
                    if count > 200000:
                        raise ValueError("Static opcode bound exceeded")
        except Exception as error:
            parse_error = type(error).__name__ + ": " + str(error)
    issues = [{"severity": "medium", "description": "Non-innocuous serialized global requires review",
               "module": item.module, "name": item.name, "upstream_safety": item.safety.value}
              for item in result.globals if item.safety != SafetyLevel.Innocuous]
    failed = result.scan_err or result.scanned_files < 1 or parse_error is not None
    print(json.dumps({"success": not failed, "files_scanned": result.scanned_files,
                      "errors": [{"message": parse_error or "Upstream scan failed or inspected zero files"}] if failed else [],
                      "upstream_scan_err": result.scan_err,
                      "validation_scope": "PICKLETOOLS_OPERANDS_NOT_LOADER_EXECUTION",
                      "issues": issues, "version": importlib.metadata.version("picklescan")}))
    sys.exit(2 if failed else 1 if issues else 0)
except Exception as error:
    print(json.dumps({"success": False, "files_scanned": 0, "issues": [],
                      "errors": [{"message": type(error).__name__ + ": " + str(error)}]}))
    sys.exit(2)
