"""Adversarial regression for the worker's irreversible audit hook.

The two dangerous operations in this file are explicitly allowlisted because
they are the test stimulus; the hook must reject both before they take effect.
"""

from __future__ import annotations

import importlib
import pickle
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.no_model_load_guard import ModelFrameworkImportBlocked, ModelLoadBlocked, install_no_model_load_guard


def main() -> None:
    install_no_model_load_guard()

    # A harmless GLOBAL+REDUCE marker proves CPython emits pickle.find_class.
    marker_pickle = b"cbuiltins" + bytes([10]) + b"str" + bytes([10, 41, 82, 46])
    try:
        pickle.loads(marker_pickle)
    except ModelLoadBlocked:
        pass
    else:
        raise AssertionError("audit hook allowed pickle global resolution")

    try:
        importlib.import_module("torch")
    except ModelFrameworkImportBlocked:
        pass
    except ModuleNotFoundError:
        raise AssertionError("runtime audit hook did not block torch import before module lookup") from None
    else:
        raise AssertionError("audit hook allowed model runtime import")

    print("PASS python_audit_event=pickle.find_class pickle_resolution=blocked torch_import=blocked")


if __name__ == "__main__":
    main()
