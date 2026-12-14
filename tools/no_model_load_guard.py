"""Fail-closed runtime guard for the persistent static-scanner worker."""

from __future__ import annotations

import sys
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


def _deny_model_loading(event: str, args: tuple[Any, ...]) -> None:
    if event == "pickle.find_class":
        raise ModelLoadBlocked("Python pickle global resolution is forbidden in the scanner worker")
    if event == "import" and args:
        module = str(args[0]).split(".", 1)[0]
        if module in _BLOCKED_IMPORT_ROOTS:
            raise ModelFrameworkImportBlocked(f"Import of model-loading framework '{module}' is forbidden in the scanner worker")


def install_no_model_load_guard() -> None:
    """Install an irreversible CPython audit hook before importing scanner tools."""
    sys.addaudithook(_deny_model_loading)
