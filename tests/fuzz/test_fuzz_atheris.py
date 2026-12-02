"""Atheris fuzzing harness and smoke tests for semver_gate."""

from __future__ import annotations

import contextlib

import pytest

from semver_gate import audit_source_pair
from semver_gate.rust_core import analyze_source_python

atheris = pytest.importorskip("atheris")


def _fuzz_one_input(data: bytes) -> None:
    fdp = atheris.FuzzedDataProvider(data)
    base_src = fdp.ConsumeUnicodeNoSurrogates(200)
    target_src = fdp.ConsumeUnicodeNoSurrogates(200)
    analyze_source_python(base_src)
    with contextlib.suppress(SyntaxError, ValueError):
        audit_source_pair({"mod.py": base_src}, {"mod.py": target_src})


def test_atheris_fuzzed_data_provider_smoke() -> None:
    seeds = [
        b"def f(a, b=1):\n    return a\n\x00def f(a):\n    return a\n",
        b"class A:\n    pass\n\x00class A:\n    __slots__ = ('x',)\n",
        b"\xff\xfe\xfd\x00invalid syntax (((",
    ]
    for seed in seeds:
        _fuzz_one_input(seed)


@pytest.mark.fuzz_long
def test_atheris_long_fuzz_corpus() -> None:
    for i in range(250):
        payload = f"def fn_{i}(x: int = {i}) -> int:\n    return x\n".encode()
        _fuzz_one_input(payload)
