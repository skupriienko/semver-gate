# semver-gate

[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Rust: 2021 (Pure Safe)](https://img.shields.io/badge/rust-safe%20%2B%200%20unsafe-orange.svg)](rust/Cargo.toml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-10b981.svg)](#installation)
[![MCP: 8 Stdio Tools](https://img.shields.io/badge/MCP-8%20Stdio%20Tools-6366f1.svg)](#mcp-server-setup)

**Catch breaking Python AST shifts, PEP 562 lazy-import gaps, `__slots__` mock breaks, C-ABI drops, and leaked `.whl` files before PyPI publish.**

Minor Python releases often break callers silently through reordered arguments, removed `__getattr__` loaders, missing `py.typed` markers, or leaked `.env` files inside wheels. `semver-gate` combines a zero-dependency Python AST and archive auditor with a `#![forbid(unsafe_code)]` Rust scanner (`semver-gate-rs`). It also includes a 7-Law Release FSM, a Classic TDD witness emitter, and an 8-tool Stdio MCP server.

---

## Before and After

```text
RAW DIFF (BLOCKED · SG_PARAM_REMOVED + SG_SLOTS_NO_DICT + SG_PEP561_MISSING):
- def fetch(url: str, timeout: int = 10) -> str  -->  def fetch(url: str) -> str
- class Client added __slots__ = ("timeout",) without "__dict__"
- wheel omits py.typed marker
```

```text
VERIFIED RELEASE (PASS · knot="sg-..." · 7/7 Release FSM Laws):
- Added optional keyword-only parameters with defaults (SG_SAFE_ADDITION)
- Kept "__dict__" inside __slots__ or class-level patch parity
- Included py.typed and verified zero zip-slip or secret leaks
```

---

## Six Audited Contract Surfaces

| # | Contract Surface | Detected Regressions |
| :-: | :--- | :--- |
| **1** | **AST Signatures** | Removed functions/methods, removed or reordered parameters, sync/async flips, default changes. |
| **2** | **PEP 562 & `__slots__`** | Removed `__getattr__` lazy loaders, `__slots__` without `__dict__`, broken `mock.patch` targets. |
| **3** | **Exception MRO** | Narrowed base classes on `*Error` and `*Exception` types. |
| **4** | **Wheel & Sdist Security** | Zip-slip `../` entries (`CWE-22`) and leaked `.env`, `.bak`, or key files (`CWE-200`). |
| **5** | **PEP 561 & Packaging** | Missing `py.typed` markers, `requires-python` bumps, and unrequested core dependency additions. |
| **6** | **Rust / C-ABI** | Removed `pub extern "C" fn` symbols and `#[no_mangle]` export drops. |

---

## Architecture

```mermaid
flowchart LR
    SRC["Base vs Target Python / Rust / Wheel"] --> AST["AST & In-Memory Archive Auditor"]
    SRC --> RUST["semver-gate-rs (Pure Safe Rust)"]
    AST --> FSM["7-Law Release FSM + SHA-256 Receipt"]
    RUST --> FSM
    FSM --> WIT["Classic TDD Pytest Witness Emitter"]
```

---

## Installation

```bash
pip install "git+https://github.com/skupriienko/semver-gate.git"
```

For local development with the Pure Safe Rust scanner:

```bash
git clone https://github.com/skupriienko/semver-gate.git
cd semver-gate
cargo build --release --manifest-path rust/Cargo.toml
pip install -e ".[dev]"
```

---

## Quickstart

```python
from semver_gate import audit_source_pair, evaluate_release_fsm, generate_tdd_witness

base = {"pkg/api.py": "def fetch(url: str, timeout: int = 10) -> str:\n    return url\n"}
target = {"pkg/api.py": "def fetch(url: str) -> str:\n    return url\n"}

report = audit_source_pair(base, target)
fsm = evaluate_release_fsm(report, version_bump="minor")
print("Passed:", report.passed, "FSM:", fsm["verdict"])
print(generate_tdd_witness(report))
```

### CLI Commands

```bash
semver-gate diff ./base_src ./target_src --json
semver-gate wheel ./dist/mypkg-1.0.0-py3-none-any.whl --json
semver-gate abi ./rust/src/lib.rs
semver-gate witness ./base_src ./target_src
semver-gate benchmark
```

---

## MCP Server Setup

Register `semver-gate` as a Stdio JSON-RPC 2.0 server (`8` tools, `<= 8,000` char output):

```json
{
  "mcpServers": {
    "semver-gate": {
      "command": "semver-gate",
      "args": ["mcp"]
    }
  }
}
```

Tools: `semver_diff`, `semver_wheel`, `semver_abi`, `semver_witness`, `semver_fsm`, `semver_chain`, `semver_laws`, `semver_benchmark`.

---

## When NOT to Use

- Do not use `semver-gate` to run full downstream integration test suites; run `pytest` in a clean environment for behavioral runtime coverage.
- Do not use `semver-gate` for non-Python, non-Rust binary `.so` symbol tables when `nm` or `objdump` is needed.

---

## Testing

```bash
cargo test --manifest-path rust/Cargo.toml
pytest -q -W error
```

See [docs/ARCHITECTURE_AND_RATIONALE.md](docs/ARCHITECTURE_AND_RATIONALE.md) for the 5-layer engineering rationale.

## License

MIT License. See [LICENSE](LICENSE).
