# Architecture and Rationale: semver-gate

> **Profile:** `software-engineering` | **Proposal Type:** `architecture` | **Door:** `Two-Way Door (Reversible)`

## Decision 1: Zero-Dependency AST, In-Memory Wheel, and Pure Safe Rust Contract Gate

### 1. CS / OS / Protocol Fundamentals
- Python public APIs depend on `ast` call signatures, PEP 562 module `__getattr__` lookup, `__slots__` class descriptor tables, ZIP central directory records in `.whl` archives (PEP 427 / PEP 561), and exported `extern "C"` symbols in native libraries.

### 2. Threat Model / Failure Mode
- Unchecked minor releases trigger `AttributeError` on lazy submodules, break downstream `unittest.mock.patch` targets, leak `.env` or backup files inside wheels (`CWE-200`, `CWE-552`), or expose zip-slip path traversal (`CWE-22`) if archives are extracted before validation.

### 3. Engineering Trade-off & Design Choice
- Contrast heavy third-party AST diff tools (`griffe` with external dependencies) vs manual git review vs a zero-dependency Python + `#![forbid(unsafe_code)]` Rust scanner (`semver-gate`, Two-Way Door, `SemVer 1.0.0` MIT). Via Negativa: cut all runtime dependencies to zero and inspect `.whl`/`.tar.gz` headers strictly in memory.

### 4. Language Runtime & Stdlib Implementation
- Implement `semver_gate` using Python `ast`, `zipfile.ZipFile.infolist()`, `tarfile.open()`, `tomllib`, and `subprocess.run(..., shell=False, timeout=5.0)` bridging to `semver-gate-rs` over stdin/stdout JSON, paired with `mcp_server.py` (8-tool Stdio MCP).

### 5. SDK / Package Use Cases & Edge Cases
- Guard zip-slip `../` members, missing `py.typed` markers, `requires-python` floor bumps, removed `pub extern "C" fn` exports, and empty archives; verify with `pytest -W error`, `ruff`, `mypy --strict`, and `cargo test`; rollback trigger: disable Rust subprocess fast-path and fall back to `analyze_source_python()` if binary invocation fails.
