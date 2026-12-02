"""Pure-Python 1:1 fallback scanner matching rust/src/lib.rs telemetry."""

from __future__ import annotations

from typing import Any

_EXTERN_C_FN_MARKER = "extern " + '"C" fn '


def analyze_source_python(text: str) -> dict[str, Any]:
    """Pure-Python 1:1 scanner matching rust/src/lib.rs telemetry."""
    lines = text.splitlines()
    py_defs = 0
    py_classes = 0
    slots_hits = 0
    getattr_hits = 0
    all_exports = 0
    mock_patch_hits = 0
    extern_c_fns = 0
    no_mangle_hits = 0
    secret_hits = 0

    for raw_line in lines:
        trimmed = raw_line.lstrip()
        if trimmed.startswith("def ") or trimmed.startswith("async def "):
            py_defs += 1
        if trimmed.startswith("class "):
            py_classes += 1
        if "__slots__" in raw_line:
            slots_hits += 1
        if trimmed.startswith("def __getattr__"):
            getattr_hits += 1
        if trimmed.startswith("__all__"):
            all_exports += 1
        if "mock.patch" in raw_line or "patch(" in raw_line:
            mock_patch_hits += 1
        if _EXTERN_C_FN_MARKER in raw_line:
            extern_c_fns += 1
        if "#[no_mangle]" in raw_line:
            no_mangle_hits += 1
        if (
            "AKIA" in raw_line
            or "ghp_" in raw_line
            or "BEGIN PRIVATE KEY" in raw_line
            or "BEGIN RSA PRIVATE KEY" in raw_line
        ):
            secret_hits += 1

    return {
        "backend": "python",
        "bytes": len(text.encode("utf-8")),
        "lines": len(lines),
        "py_defs": py_defs,
        "py_classes": py_classes,
        "slots_hits": slots_hits,
        "getattr_hits": getattr_hits,
        "all_exports": all_exports,
        "mock_patch_hits": mock_patch_hits,
        "extern_c_fns": extern_c_fns,
        "no_mangle_hits": no_mangle_hits,
        "secret_hits": secret_hits,
    }
