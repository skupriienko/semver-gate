"""Compatibility re-export shim for `semver_gate.rust_core`."""

from __future__ import annotations

from .rust_core import (
    _find_rust_binary,
    analyze_source_fast,
    analyze_source_python,
    analyze_source_rust,
)

__all__ = [
    "_find_rust_binary",
    "analyze_source_fast",
    "analyze_source_python",
    "analyze_source_rust",
]
