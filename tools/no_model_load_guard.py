"""Fail-closed runtime guard for the persistent static-scanner worker."""

from __future__ import annotations

import sys
from importlib.abc import MetaPathFinder
from typing import Any


_BLOCKED_IMPORT_ROOTS = {
    "torch",
    "tensorflow",
    "keras",
    "transformers",
    "onnxruntime",
    "joblib",
}


class ModelLoadBlocked(PermissionError):
    """Raised when worker code attempts model deserialization or inference."""


class ModelFrameworkImportBlocked(ImportError):
    """Blocked optional frameworks must behave as unavailable imports to static tools."""

def _check_framework_import(name: str) -> None:
    root = name.split(".", 1)[0]
    if root in _BLOCKED_IMPORT_ROOTS:
        raise ModelFrameworkImportBlocked(f"Import of model-loading framework '{root}' is forbidden in the scanner worker")


class _RejectModelFrameworks(MetaPathFinder):
    def find_spec(self, fullname: str, path=None, target=None):
        _check_framework_import(fullname)
        return None


def _deny_model_loading(event: str, args: tuple[Any, ...]) -> None:
    if event == "pickle.find_class":
        raise ModelLoadBlocked("Python pickle global resolution is forbidden in the scanner worker")
    if event == "import" and args:
        _check_framework_import(str(args[0]))


def install_no_model_load_guard() -> None:
    """Guard importlib module lookup as well as CPython audit events."""
    sys.meta_path.insert(0, _RejectModelFrameworks())
    sys.addaudithook(_deny_model_loading)
