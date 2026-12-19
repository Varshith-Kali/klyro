"""Restrict upstream dependency resolution to Klyro's supported Python runtime.

The canonical application source stays at its pinned commit. This explicit,
idempotent packaging overlay rejects unexpected upstream project metadata.
"""
import hashlib
import pathlib
import sys

EXPECTED = "7ae224dfc7b03ff39f3dd896e98d07d97f634f1b13e7a237e71d95341e2680ee"
SUFFIX = '\n# Klyro audited dependency overlay\n[tool.uv]\nenvironments = ["python_full_version >= \'3.11.15\'"]\n'
project = pathlib.Path(sys.argv[1]) / "pyproject.toml"
source = project.read_bytes().replace(b"\r\n", b"\n").decode("utf-8")
if source.endswith(SUFFIX):
    source = source[:-len(SUFFIX)]
if hashlib.sha256(source.encode()).hexdigest() != EXPECTED:
    raise SystemExit("Unexpected OWASP AIBOM project metadata; review the pinned source before applying the overlay")
project.write_bytes((source + SUFFIX).encode())
print("OWASP AIBOM packaging overlay: Python >=3.11.15; source metadata verified")
