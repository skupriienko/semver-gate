"""Safe subprocess worker bridge to `#![forbid(unsafe_code)]` `semver-gate-rs`."""

from __future__ import annotations

import json
import os
import shutil
import subprocess  # nosec B404 # noqa: S404
from pathlib import Path
from typing import Any


def _find_rust_binary() -> Path | None:
    pkg_dir = Path(__file__).resolve().parent.parent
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


def analyze_source_rust(text: str) -> dict[str, Any] | None:
    """Invoke `#![forbid(unsafe_code)]` `semver-gate-rs` over stdin/stdout (no shell)."""
    bin_path = _find_rust_binary()
    if bin_path is None:
        return None
    try:
        proc = subprocess.run(  # nosec B603 # noqa: S603
            [str(bin_path)],
            input=text.encode("utf-8"),
            capture_output=True,
            check=True,
            timeout=5.0,
        )
        return dict(json.loads(proc.stdout.decode("utf-8")))
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return None
