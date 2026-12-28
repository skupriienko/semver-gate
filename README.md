# semver-gate

[![Version: 1.0.1](https://img.shields.io/badge/version-1.0.1-blue.svg)](CHANGELOG.md)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![Rust: 2021 (Pure Safe)](https://img.shields.io/badge/rust-safe%20%2B%200%20unsafe-orange.svg)](rust/Cargo.toml)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Dependencies: Zero](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-10b981.svg)](#installation)
[![MCP: 8 Stdio Tools](https://img.shields.io/badge/MCP-8%20Stdio%20Tools-6366f1.svg)](#mcp-server-setup)

**Catch breaking Python AST shifts, PEP 562 lazy-import gaps, `__slots__` mock breaks, C-ABI drops, and leaked `.whl` files before PyPI publish.**

## The Problem — `semver-gate` pairs a zero-dependency Python AST and in-memory archive auditor with a `#![forbid(unsafe_code)]` Rust scanner (`semver-gate-rs`), a 7-law Release FSM, a Classic TDD witness emitter, and an 8-tool Stdio MCP server.

See [Architecture](docs/ARCHITECTURE.md) and [Competitive Research](docs/COMPETITIVE_RESEARCH.md) for details.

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

## Technical Architecture & Specialist Reference

- **AST & Runtime Parity (`src/semver_gate/ast_diff.py`):** `parse_module_surface()` and `audit_source_pair()` compare `FuncSig`, `ClassSig`, and `ModuleSurface` across base and target trees to catch removed symbols, parameter shifts, sync/async flips, PEP 562 `__getattr__` removals, `__slots__` without `__dict__`, `mock.patch` target breaks, and narrowed exception MROs.
- **In-Memory Archive & ABI Auditor (`src/semver_gate/wheel_abi.py`):** `audit_wheel_or_sdist()` inspects `.whl` and `.tar.gz` archives strictly in memory (`zipfile`/`tarfile`) for zip-slip `../` (`SG_ZIP_SLIP`, CWE-22), leaked secrets/backups (`SG_SECRET_FILE_LEAK`, CWE-200), missing `py.typed` (`SG_PEP561_MISSING`), `pyproject.toml` floor bumps, and Rust `pub extern "C" fn` / `#[no_mangle]` symbol removals.
- **Release FSM & TDD Witness (`fsm.py`, `tdd_witness.py`):** `evaluate_release_fsm()` enforces `RELEASE_FSM_LAWS` (`LAW_01..LAW_07`) with SHA-256 receipt knots; `generate_tdd_witness()` emits failing `pytest` witnesses for breaking findings.
- **Pure Safe Rust Scanner (`rust/src/lib.rs`, `semver-gate-rs`):** `#![forbid(unsafe_code)]`, zero external crates. Exposes `scan_source()` and `to_json()`, invoked via `rust_bridge.py` (`shell=False`, `timeout=5.0`) with a 1:1 pure-Python fallback.
- **Stdio MCP Server (`mcp_server.py`):** JSON-RPC 2.0 server (`serve_stdio()`, `handle_jsonrpc_request()`, `run_release_chain()`) with 8 tools bounded to `<= 8,000` chars.
- See [docs/spec.md](docs/spec.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/ARCHITECTURE_AND_RATIONALE.md](docs/ARCHITECTURE_AND_RATIONALE.md), [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md), and [docs/USAGE_AND_EXAMPLES.md](docs/USAGE_AND_EXAMPLES.md).

---

## Competitive Comparison Matrix

| Capability | `semver-gate` | Heavy Framework | Manual Scripts |
| :--- | :--- | :--- | :--- |
| Runtime dependencies | `0` (pure stdlib) | Heavy transitive tree | Ad-hoc |
| Determinism & repeatability | Deterministic / reproducible | Nondeterministic / config-heavy | Fragile |
| Safety & validation | Strict contracts + fallback | Partial | None |
| Native acceleration | Optional `#![forbid(unsafe_code)]` Rust | Rarely | None |
| Documentation standard | Reader-first (`ARCHITECTURE` + `COMPETITIVE_RESEARCH`) | Varies | Minimal |

See [docs/COMPETITIVE_RESEARCH.md](docs/COMPETITIVE_RESEARCH.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for full details and verified citations.

## When NOT to Use

- Do not use `semver-gate` to run full downstream integration test suites; run `pytest` in a clean environment for behavioral runtime coverage.
- Do not use `semver-gate` for non-Python, non-Rust binary `.so` symbol tables when `nm` or `objdump` is needed.

---

## Testing

```bash
cargo test --manifest-path rust/Cargo.toml
pytest -q -W error
```

See [docs/ARCHITECTURE_AND_RATIONALE.md](docs/ARCHITECTURE_AND_RATIONALE.md) for the 5-layer engineering rationale and [docs/USAGE_AND_EXAMPLES.md](docs/USAGE_AND_EXAMPLES.md) for usage examples.

## Maintainer

Serhii Kupriienko (@skupriienko) — https://github.com/skupriienko · https://skupriienko.github.io/

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
