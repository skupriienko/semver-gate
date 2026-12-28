# Architecture: `semver-gate` (v1.0.4)

`semver-gate` catches breaking Python AST shifts, **PEP 562** lazy-import gaps, `__slots__` mock breaks, C-ABI drops, and leaked wheel secrets **before PyPI publish** via a zero-dependency AST/archive auditor, Pure Safe Rust (`#![forbid(unsafe_code)]`) scanner, **7-law Release FSM**, and **Classic TDD witness emitter**.

## System Pipeline (ASCII Architecture)

```text
+-----------------------------------------------------------------------+
|  Entrypoints: CLI (`semver-gate`) | Python API | Stdio MCP Server     |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  Plane 1: AST Contract & PEP Compliance Auditor                       |
|  - Compares old/new Python AST signatures (classes, args, returns)    |
|  - Audits PEP 561 (`py.typed`), PEP 562 (`__getattr__`), PEP 770 SBOM |
|  - Detects `__slots__` mock breaks and C-ABI symbol drops             |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  Plane 2: Wheel Archive & Pure Safe Rust Secret Scanner               |
|  - Inspects `.whl` zip entries without executing package code         |
|  - Pure Safe Rust scanner with pure-Python fallback parity            |
|  - Flags leaked secrets, unexpected binaries, and missing metadata    |
+-----------------------------------------------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------+
|  Plane 3: 7-Law Release FSM (`fsm.py`) & TDD Witness (`tdd_witness`)  |
|  - Enforces deterministic release progression before PyPI publish     |
|  - Emits Classic TDD witness artifacts for regression proof           |
+-----------------------------------------------------------------------+
```

## Module Layout & Real Symbols

| Module Path | Responsibility | Key Symbols / Contracts |
| :--- | :--- | :--- |
| `src/semver_gate/cli.py` | CLI entrypoint (`semver-gate`) | `main()` — AST diff, wheel audit, release FSM, TDD witness |
| `src/semver_gate/fsm.py` | 7-law Release FSM | Deterministic state transitions gating publish; targeted by `mutmut` |
| `src/semver_gate/tdd_witness.py` | Classic TDD witness emitter | Produces reproducible witness checks for contract breaks; targeted by `mutmut` |
| `src/semver_gate/py.typed` | PEP 561 typing marker | Full `mypy --strict` coverage |
| `src/semver_gate/rust_core/py.typed` | PEP 561 typing marker | Typing metadata for Rust scanner bridge |
| `rust/` | Pure Safe Rust scanner | `#![forbid(unsafe_code)]` high-speed archive/secret scanner |

## Core Correctness Invariants

1. **Zero Execution of Untrusted Code:** AST and wheel archive inspection never `import` or execute target package code.
2. **7-Law Release FSM (`fsm.py`):** Blocks release progression if any mandatory contract, security, or witness law fails.
3. **PEP 561 / 562 / 770 Alignment:** Verifies typing markers (`py.typed`), lazy-import `__getattr__` gaps, and embedded wheel SBOM presence (`.dist-info/sboms/`).
4. **Secret-Leak Prevention:** Scans wheel archive payloads before upload to PyPI to catch accidental credentials or dev artifacts.
5. **Zero Runtime Dependencies:** `dependencies = []` in `pyproject.toml`; pure stdlib + optional Pure Safe Rust acceleration.
6. **Classic TDD Witness:** Emits concrete failing/passing witness checks (`tdd_witness.py`) proving contract stability.

## End-to-End Execution Flow

1. **Select Target:** Accept old/new source trees, git refs, or built `.whl` archive via `semver-gate`.
2. **Static AST Diff:** Parse Python modules into ASTs and detect removed/renamed public symbols, changed parameter kinds/defaults, `__slots__` changes, and PEP 562 lazy-import mismatches.
3. **Wheel Security Scan:** Inspect `.whl` zip archive contents via Pure Safe Rust scanner (or pure-Python parity path) for leaked secrets, C-ABI drops, and PEP 770 SBOM metadata.
4. **FSM Evaluation:** Run `fsm.py` across all 7 release laws to decide `PASS` vs. `BLOCK`.
5. **Witness Emission:** Generate reproducible `tdd_witness.py` artifacts and exit `0` (safe to publish) or non-zero (block publish).

## Typing, Quality & Verification Gates

- **Type Checking:** `mypy --strict` (`python_version = "3.11"`, `warn_return_any = true`, `warn_unused_configs = true`).
- **Linting & Style:** `ruff` (`line-length = 120`, rules `E, F, W, I, UP, B, SIM, S`).
- **Testing Matrix:** `pytest -ra -q -W error` across `tests/`, property-based (`hypothesis>=6.100.0`), and `fuzz_long` fuzzing.
- **Mutation Testing:** `mutmut` directly mutates `src/semver_gate/fsm.py` and `src/semver_gate/tdd_witness.py`.
- **Compatibility:** Python 3.10–3.14, Apache-2.0 licensed with `NOTICE`.

## Performance & Resource Profile

| Gate Stage | Input Surface | Hardware / Runtime | Complexity |
| :--- | :--- | :--- | :--- |
| AST contract diff | Python source tree | CPU / stdlib `ast` | Linear in source bytes |
| Wheel secret scan | `.whl` archive | Pure Safe Rust / Python | Linear in uncompressed bytes |
| PEP 561/562/770 audit | Package metadata & AST | CPU / stdlib `zipfile` | Constant–linear |
| 7-law Release FSM | Structured check report | CPU (`fsm.py`) | `O(1)` state evaluation |

## AIAG-VDA FMEA (Failure Modes & Effects Analysis)

| # | Failure Mode | Effect | S | O | D | RPN | Mitigation |
| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| 1 | Dynamic `__getattr__` (PEP 562) hides broken export | Silent runtime `AttributeError` | 8 | 3 | 3 | 72 | Explicit PEP 562 lazy-import consistency audit |
| 2 | Secret leaked inside built `.whl` archive | Credential compromise on PyPI | 10 | 2 | 2 | 40 | Pre-publish archive scan via Safe Rust / Python |
| 3 | Release FSM allows bypass on partial failure | Breaking release shipped | 9 | 2 | 2 | 36 | `mutmut` mutation testing on `src/semver_gate/fsm.py` |
| 4 | `__slots__` change breaks downstream mocks | Test/runtime breakage | 7 | 3 | 3 | 63 | AST class `__slots__` contract comparison |
| 5 | Missing PEP 770 SBOM in binary wheel | Blind supply-chain audit | 6 | 4 | 2 | 48 | Explicit `.dist-info/sboms/` inspection |
| 6 | C-ABI symbol drop in native extension | Segfault / `ImportError` | 9 | 2 | 3 | 54 | Wheel binary/ABI symbol check before publish |
| 7 | False-positive witness check | Ignored CI gate | 5 | 3 | 3 | 45 | `mutmut` verification on `src/semver_gate/tdd_witness.py` |

## Security & Operational Boundaries

- **Offline / Zero Egress:** Scans local repos and wheels without contacting PyPI or external APIs.
- **No Code Execution:** Uses static `ast` and `zipfile` inspection rather than dynamic module imports.
- **Non-Goals:** `semver-gate` is not a full runtime type checker (use `mypy`/`pyright`) or a C/C++ DWARF ABI dumper (use `abi-dumper` / `abigail`).

## 7-Law Release FSM (`src/semver_gate/fsm.py`)
- Models release verification as deterministic, auditable state transitions.
- Rejects publish progression if any mandatory law (AST compatibility, PEP 561/562/770 hygiene, wheel secret cleanliness, C-ABI continuity, witness check) fails.
- Directly mutation-tested with `mutmut` to eliminate silent guard regressions.

## Classic TDD Witness (`src/semver_gate/tdd_witness.py`)
- Emits concrete witness tests demonstrating how a detected contract shift behaves.
- Bridges static AST detection with executable regression proofs before PyPI upload.
- Directly mutation-tested with `mutmut`.

## CLI & Packaging Details
- Console script: `semver-gate` resolves to `semver_gate.cli:main`.
- Build backend: `setuptools>=75.0.0` + `wheel`.
- Zero external runtime dependencies (`dependencies = []`).
- Typing markers: `src/semver_gate/py.typed` and `src/semver_gate/rust_core/py.typed`.
- License: Apache-2.0.
