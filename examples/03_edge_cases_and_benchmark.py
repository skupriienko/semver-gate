"""Edge cases & benchmark: PEP 562, __slots__, MRO narrowing, and Rust/Python parity."""

from __future__ import annotations

import time

from semver_gate import audit_source_pair, run_release_chain
from semver_gate.rust_core import analyze_source_fast, analyze_source_python


def main() -> None:
    base = {
        "pkg/__init__.py": "def __getattr__(name: str):\n    raise AttributeError(name)\n",
        "pkg/core.py": "class BaseErr(Exception): pass\nclass ApiError(BaseErr): pass\nclass Client:\n    pass\n",
    }
    target = {
        "pkg/__init__.py": "",
        "pkg/core.py": "class ApiError(RuntimeError): pass\nclass Client:\n    __slots__ = ('url',)\n",
    }
    report = audit_source_pair(base, target)
    codes = sorted({f.code for f in report.findings})
    print("edge_case_codes=", codes)

    sample = "class S:\n    __slots__ = ('x',)\ndef fn():\n    pass\n"
    py_stats = analyze_source_python(sample)
    fast_stats = analyze_source_fast(sample)
    print(f"scanner_backend={fast_stats['backend']} py_defs={py_stats['py_defs']}")

    t0 = time.perf_counter()
    chain = run_release_chain(
        {f"pkg/m_{i}.py": "def f(x: int) -> int:\n    return x\n" for i in range(50)},
        {f"pkg/m_{i}.py": "def f(x: int, *, flag: bool = False) -> int:\n    return x\n" for i in range(50)},
        version_bump="minor",
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"benchmark_passed={chain['passed']} elapsed_ms={elapsed_ms:.2f}")


if __name__ == "__main__":
    main()
