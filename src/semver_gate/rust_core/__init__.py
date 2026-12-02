"""Pure Safe Rust worker + 1:1 Python fallback facade for semver-gate."""

from __future__ import annotations

from typing import Any

from .fallback import analyze_source_python
from .worker import _find_rust_binary, analyze_source_rust


def analyze_source_fast(text: str, *, prefer_rust: bool = True) -> dict[str, Any]:
    """Run Rust telemetry scanner when available, falling back to 1:1 Python."""
    if prefer_rust:
        rs = analyze_source_rust(text)
        if rs is not None:
            return rs
    return analyze_source_python(text)


__all__ = [
    "_find_rust_binary",
    "analyze_source_fast",
    "analyze_source_python",
    "analyze_source_rust",
]
