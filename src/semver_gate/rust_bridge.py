"""Safe subprocess bridge to #![forbid(unsafe_code)] `semver-gate-rs` with 1:1 Python fallback."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # noqa: S404
from pathlib import Path
from typing import Any


def _find_rust_binary() -> Path | None:
    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parent.parent
    bin_name = "semver-gate-rs.exe" if os.name == "nt" else "semver-gate-rs"
    candidates = [
        pkg_dir / bin_name,
        repo_root / "rust" / "target" / "release" / bin_name,
        repo_root / "rust" / "target" / "debug" / bin_name,
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    found = shutil.which(bin_name)
    return Path(found) if found else None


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
        if 'extern "C" fn ' in raw_line:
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


def analyze_source_rust(text: str) -> dict[str, Any] | None:
    """Invoke `#![forbid(unsafe_code)]` `semver-gate-rs` over stdin/stdout (no shell)."""
    bin_path = _find_rust_binary()
    if bin_path is None:
        return None
    try:
        proc = subprocess.run(  # noqa: S603
            [str(bin_path)],
            input=text.encode("utf-8"),
            capture_output=True,
            check=True,
            timeout=5.0,
        )
        return dict(json.loads(proc.stdout.decode("utf-8")))
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None


def analyze_source_fast(text: str, *, prefer_rust: bool = True) -> dict[str, Any]:
    """Run Rust telemetry scanner when available, falling back to 1:1 Python."""
    if prefer_rust:
        rs = analyze_source_rust(text)
        if rs is not None:
            return rs
    return analyze_source_python(text)
