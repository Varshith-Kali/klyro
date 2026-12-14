#!/usr/bin/env python3
"""
Persistent Python Tool Worker for the platform.

Imports available static security scanner libraries ONCE at startup and serves
framed length-prefixed JSON requests over stdin/stdout without spawning a new
Python interpreter per artifact.

Supported tools (never stubbed; missing libraries return honest tool_unavailable):
  - modelaudit_picklescan (Rust pickle engine shipped via PyPI wheel: scan_file / scan_bytes / scan_stream)
  - modelaudit (promptfoo/modelaudit Python API)
  - modelscan (protectai/modelscan Python API)
  - fickling (trailofbits/fickling Python API)
  - owasp_aibom (GenAI-Security-Project/aibom-generator library import)

SAFETY: Model weights are NEVER loaded or executed. Static inspection only.
"""

from __future__ import annotations

import base64
import io
import json
import os
import sys
from no_model_load_guard import install_no_model_load_guard

# Install before importing any third-party scanner library. The guard rejects
# pickle global resolution and any import of a model runtime in this process.
install_no_model_load_guard()

import time
import traceback
from typing import Any, Dict, List, Optional, Tuple

try:
    import resource
except ImportError:  # Windows has no `resource`; RSS is queried through Win32 below.
    resource = None  # type: ignore[assignment]


def get_rss_bytes() -> int:
    try:
        if sys.platform == "win32":
            import ctypes
            from ctypes import wintypes

            class PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
            return 0
        if resource is None:
            return 0
        usage = resource.getrusage(resource.RUSAGE_SELF)
        # Linux ru_maxrss is KiB; macOS is bytes
        return int(usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024))
    except Exception:
        return 0


def write_frame(obj: Dict[str, Any]) -> None:
    body = json.dumps(obj, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    header = f"{len(body)}\n".encode("ascii")
    out = sys.stdout.buffer
    out.write(header)
    out.write(body)
    out.write(b"\n")
    out.flush()


def read_frame() -> Optional[Dict[str, Any]]:
    inp = sys.stdin.buffer
    line = inp.readline()
    if not line:
        return None
    length_str = line.decode("ascii", errors="replace").strip()
    if not length_str.isdigit():
        return {"id": "malformed", "op": "invalid"}
    length = int(length_str)
    if length <= 0 or length > 32 * 1024 * 1024:
        return {"id": "oversized", "op": "invalid"}
    body = inp.read(length)
    # consume trailing newline
    inp.read(1)
    return json.loads(body.decode("utf-8"))


class LoadedTools:
    def __init__(self, target_tool: Optional[str]) -> None:
        self.versions: Dict[str, Optional[str]] = {}
        self.errors: Dict[str, str] = {}
        self.modules: Dict[str, Any] = {}
        requested = [target_tool] if target_tool else [
            "modelaudit_picklescan",
            "modelaudit",
            "modelscan",
            "fickling",
            "owasp_aibom",
        ]
        for tool in requested:
            self._load_one(tool)

    def _load_one(self, tool: str) -> None:
        try:
            if tool == "modelaudit_picklescan":
                import modelaudit_picklescan as mod  # type: ignore

                self.modules[tool] = mod
                self.versions[tool] = getattr(mod, "__version__", "installed")
            elif tool == "modelaudit":
                import modelaudit as mod  # type: ignore

                self.modules[tool] = mod
                self.versions[tool] = getattr(mod, "__version__", "installed")
            elif tool == "modelscan":
                import modelscan as mod  # type: ignore
                from modelscan.modelscan import ModelScan  # type: ignore
                from modelscan.settings import DEFAULT_SETTINGS  # type: ignore

                self.modules[tool] = (mod, ModelScan, DEFAULT_SETTINGS)
                self.versions[tool] = getattr(mod, "__version__", "installed")
            elif tool == "fickling":
                import fickling as mod  # type: ignore
                from fickling.fickle import Pickled  # type: ignore
                from fickling.analysis import check_safety  # type: ignore

                self.modules[tool] = (mod, Pickled, check_safety)
                self.versions[tool] = getattr(mod, "__version__", "installed")
            elif tool == "owasp_aibom":
                import aibom_generator as mod  # type: ignore

                self.modules[tool] = mod
                self.versions[tool] = getattr(mod, "__version__", "installed")
            else:
                self.errors[tool] = f"Unknown tool '{tool}'"
        except Exception as exc:
            self.versions[tool] = None
            self.errors[tool] = f"{type(exc).__name__}: {exc}"


def _norm_severity(raw: Any) -> str:
    s = str(raw or "medium").lower()
    if s in ("critical", "high", "medium", "low", "info"):
        return s
    if s in ("error", "severe", "unsafe", "likely_unsafe"):
        return "high"
    if s in ("warning", "warn", "suspicious"):
        return "medium"
    return "info"


def run_modelaudit_picklescan(
    mod: Any, data: Optional[bytes], file_path: Optional[str], file_name: str
) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
    if data is not None and hasattr(mod, "scan_bytes"):
        report = mod.scan_bytes(data, source=file_name)
    elif data is not None and hasattr(mod, "scan_stream"):
        report = mod.scan_stream(io.BytesIO(data), source=file_name)
    elif file_path and hasattr(mod, "scan_file"):
        report = mod.scan_file(file_path)
    else:
        raise RuntimeError("modelaudit_picklescan exposes neither scan_bytes/scan_stream nor scan_file")

    findings_out: List[Dict[str, Any]] = []
    raw_findings = getattr(report, "findings", None) or (report.get("findings", []) if isinstance(report, dict) else [])
    for idx, item in enumerate(raw_findings):
        if isinstance(item, dict):
            sev = _norm_severity(item.get("severity"))
            code = str(item.get("code") or item.get("rule_code") or f"MAPS-{idx:03d}")
            msg = str(item.get("message") or item.get("title") or "Pickle finding")
            g = item.get("global") or item.get("symbol")
            globs = [str(g)] if g else []
        else:
            sev = _norm_severity(getattr(item, "severity", "medium"))
            code = str(getattr(item, "code", None) or getattr(item, "rule_code", None) or f"MAPS-{idx:03d}")
            msg = str(getattr(item, "message", None) or getattr(item, "title", None) or str(item))
            g = getattr(item, "global_name", None) or getattr(item, "symbol", None)
            globs = [str(g)] if g else []
        findings_out.append(
            {
                "code": code,
                "severity": sev,
                "category": "deserialization",
                "title": msg,
                "globals": globs,
                "evidence": [f"tool=modelaudit_picklescan", f"code={code}"] + ([f"global={globs[0]}"] if globs else []),
            }
        )

    status = "clean"
    if any(f["severity"] in ("critical", "high") for f in findings_out):
        status = "malicious"
    elif findings_out:
        status = "suspicious"
    return status, findings_out, {"engine": "rust_modelaudit_picklescan", "findings_count": len(findings_out)}


def run_fickling(
    bundle: Tuple[Any, Any, Any], data: Optional[bytes], file_path: Optional[str], file_name: str
) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
    _mod, Pickled, check_safety = bundle
    lower = file_name.lower()
    if not lower.endswith((".pkl", ".pickle", ".pt", ".pth", ".bin", ".ckpt", ".joblib", ".dill", ".dat", ".data")):
        return "not_applicable", [], {"reason": "non-pickle format"}
    raw = data if data is not None else open(file_path, "rb").read()  # type: ignore[arg-type]
    if raw.startswith(b"PK\x03\x04"):
        import tempfile
        from fickling_archive_scan import inspect_archive
        with tempfile.NamedTemporaryFile(delete=False, suffix=".zip") as tf:
            tf.write(raw)
            archive_path = tf.name
        try:
            report = inspect_archive(archive_path)
        finally:
            os.unlink(archive_path)
        issues = [
            {"code": "FICKLING-ARCHIVE", "severity": "high" if member["severity"] in ("LIKELY_UNSAFE", "OVERTLY_MALICIOUS") else "medium",
             "category": "deserialization", "title": f"Fickling {member['severity']}: {member['member']}", "globals": [],
             "evidence": [member["analysis"], f"archive_member={member['member']}"]}
            for member in report["members"] if member["severity"] != "LIKELY_SAFE"
        ]
        status = "malicious" if report["severity"] == "OVERTLY_MALICIOUS" else "suspicious" if issues else "clean"
        return status, issues, report
    pickled = Pickled.load(io.BytesIO(raw))
    results = check_safety(pickled)
    findings_out: List[Dict[str, Any]] = []
    severity_value = getattr(results, "severity", "LIKELY_SAFE")
    severity_label = str(getattr(severity_value, "name", severity_value)).upper()
    # Fickling 0.1.13 exposes detailed_results as a method (not a property).
    # Prefer the stable serialized report shape and keep parsing static.
    serialized = results.to_dict() if callable(getattr(results, "to_dict", None)) else {}
    detailed = serialized.get("detailed_results", {}) if isinstance(serialized, dict) else {}
    detailed = detailed if isinstance(detailed, dict) else {}
    for rule_name, detail in detailed.items():
        findings_out.append(
            {
                "code": f"FICKLING-{rule_name}",
                "severity": "high" if "UNSAFE" in severity_label or "OVERTLY" in severity_label else "medium",
                "category": "deserialization",
                "title": f"Fickling {rule_name}: {str(detail)[:240]}",
                "globals": [],
                "evidence": [f"fickling_rule={rule_name}", f"severity={severity_label}"],
            }
        )
    if "OVERTLY_MALICIOUS" in severity_label:
        status = "malicious"
    elif "UNSAFE" in severity_label or "SUSPICIOUS" in severity_label or findings_out:
        status = "suspicious"
    else:
        status = "clean"
    return status, findings_out, {"fickling_severity": severity_label}


def run_modelscan(
    bundle: Tuple[Any, Any, Any], data: Optional[bytes], file_path: Optional[str], file_name: str
) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
    _mod, ModelScan, DEFAULT_SETTINGS = bundle
    scanner = ModelScan(settings=DEFAULT_SETTINGS)
    if file_path:
        res = scanner.scan(file_path)
    elif data is not None:
        import tempfile

        suffix = os.path.splitext(file_name)[1] or ".bin"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tf:
            tf.write(data)
            tmp_path = tf.name
        try:
            res = scanner.scan(tmp_path)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    else:
        raise ValueError("Neither file_path nor bytes provided")

    issues = res.get("issues", []) if isinstance(res, dict) else []
    findings_out: List[Dict[str, Any]] = []
    for idx, issue in enumerate(issues):
        sev = _norm_severity(issue.get("severity") if isinstance(issue, dict) else getattr(issue, "severity", "medium"))
        desc = str(issue.get("description") if isinstance(issue, dict) else getattr(issue, "description", "ModelScan issue"))
        findings_out.append(
            {
                "code": f"MODELSCAN-{idx:03d}",
                "severity": sev,
                "category": "deserialization",
                "title": desc[:300],
                "globals": [],
                "evidence": [f"tool=modelscan", f"severity={sev}"],
            }
        )
    status = "clean"
    if not isinstance(res, dict):
        raise RuntimeError("ModelScan returned no structured report")
    if res.get("errors"):
        status = "error"
    elif res.get("summary", {}).get("scanned", {}).get("total_scanned", 0) == 0:
        status = "not_applicable"
    elif any(f["severity"] in ("critical", "high") for f in findings_out):
        status = "malicious"
    elif findings_out:
        status = "suspicious"
    return status, findings_out, {"issues_count": len(findings_out)}


def run_modelaudit(
    mod: Any, data: Optional[bytes], file_path: Optional[str], file_name: str
) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
    if not file_path and data is not None:
        import tempfile

        suffix = os.path.splitext(file_name)[1] or ".bin"
        with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tf:
            tf.write(data)
            tmp_path = tf.name
        try:
            return run_modelaudit(mod, None, tmp_path, file_name)
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
    if hasattr(mod, "scan_file"):
        report = mod.scan_file(file_path)
    elif hasattr(mod, "core") and hasattr(mod.core, "scan_file"):
        report = mod.core.scan_file(file_path)
    else:
        raise RuntimeError("modelaudit module does not expose scan_file API")
    issues = getattr(report, "issues", None) or (report.get("issues", []) if isinstance(report, dict) else [])
    findings_out: List[Dict[str, Any]] = []
    for idx, issue in enumerate(issues):
        sev = _norm_severity(issue.get("severity") if isinstance(issue, dict) else getattr(issue, "severity", "medium"))
        msg = str(issue.get("message") if isinstance(issue, dict) else getattr(issue, "message", str(issue)))
        code = str((issue.get("rule_code") if isinstance(issue, dict) else getattr(issue, "rule_code", None)) or f"MA-{idx:03d}")
        findings_out.append(
            {
                "code": code,
                "severity": sev,
                "category": "deserialization",
                "title": msg[:300],
                "globals": [],
                "evidence": [f"tool=modelaudit", f"code={code}"],
            }
        )
    status = "clean"
    if any(f["severity"] in ("critical", "high") for f in findings_out):
        status = "malicious"
    elif findings_out:
        status = "suspicious"
    return status, findings_out, {"issues_count": len(findings_out)}


def main() -> int:
    target_tool = os.environ.get("PLATFORM_WORKER_TOOL") or None
    loaded = LoadedTools(target_tool)
    jobs_handled = 0

    while True:
        req = read_frame()
        if req is None:
            return 0
        req_id = str(req.get("id") or "unknown")
        op = str(req.get("op") or "")
        t0 = time.perf_counter()

        if op == "shutdown":
            write_frame(
                {
                    "id": req_id,
                    "ok": True,
                    "status": "ok",
                    "rss_bytes": get_rss_bytes(),
                    "jobs_handled": jobs_handled,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
            return 0

        if op in ("ping", "health"):
            write_frame(
                {
                    "id": req_id,
                    "ok": True,
                    "status": "ok",
                    "tool": str(req.get("tool") or target_tool or ""),
                    "rss_bytes": get_rss_bytes(),
                    "jobs_handled": jobs_handled,
                    "raw_metadata": {
                        "versions": loaded.versions,
                        "errors": loaded.errors,
                        "pid": os.getpid(),
                        "python_version": sys.version.split()[0],
                    },
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
            continue

        tool = str(req.get("tool") or target_tool or "")
        if tool not in loaded.modules:
            err = loaded.errors.get(tool, f"Tool '{tool}' is not installed in this Python environment")
            write_frame(
                {
                    "id": req_id,
                    "ok": False,
                    "status": "tool_unavailable",
                    "tool": tool,
                    "tool_version": None,
                    "error_code": "TOOL_UNAVAILABLE",
                    "error_message": err,
                    "rss_bytes": get_rss_bytes(),
                    "jobs_handled": jobs_handled,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
            continue

        try:
            jobs_handled += 1
            file_path = req.get("file_path")
            file_name = str(req.get("file_name") or (os.path.basename(file_path) if file_path else "artifact.bin"))
            b64 = req.get("bytes_base64")
            data = base64.b64decode(b64) if isinstance(b64, str) else None

            if tool == "modelaudit_picklescan":
                status, findings, meta = run_modelaudit_picklescan(loaded.modules[tool], data, file_path, file_name)
            elif tool == "fickling":
                status, findings, meta = run_fickling(loaded.modules[tool], data, file_path, file_name)
            elif tool == "modelscan":
                status, findings, meta = run_modelscan(loaded.modules[tool], data, file_path, file_name)
            elif tool == "modelaudit":
                status, findings, meta = run_modelaudit(loaded.modules[tool], data, file_path, file_name)
            else:
                status, findings, meta = "error", [], {"error": f"Unsupported scan op for {tool}"}

            write_frame(
                {
                    "id": req_id,
                    "ok": True,
                    "status": status,
                    "tool": tool,
                    "tool_version": loaded.versions.get(tool),
                    "findings": findings,
                    "raw_metadata": meta,
                    "rss_bytes": get_rss_bytes(),
                    "jobs_handled": jobs_handled,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )
        except Exception as exc:
            write_frame(
                {
                    "id": req_id,
                    "ok": False,
                    "status": "error",
                    "tool": tool,
                    "tool_version": loaded.versions.get(tool),
                    "error_code": type(exc).__name__,
                    "error_message": f"{exc} | {traceback.format_exc(limit=3).strip()}",
                    "rss_bytes": get_rss_bytes(),
                    "jobs_handled": jobs_handled,
                    "duration_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                }
            )


if __name__ == "__main__":
    raise SystemExit(main())
