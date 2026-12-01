# Changelog

## 1.0.0 (2026-12-01)

- Initial release of `semver-gate` (Python 3.10–3.14 + `#![forbid(unsafe_code)]` Rust scanner `semver-gate-rs`, zero runtime dependencies).
- Six-surface AST & packaging contract auditing: AST signatures, PEP 562 lazy submodules, `__slots__` instance-mocking parity, `mock.patch` targets, exception MRO, `.whl`/`.tar.gz` security (zip-slip `CWE-22`, secret leaks `CWE-200`, PEP 561 `py.typed`, PEP 770 SBOM), `pyproject.toml` floors, and `pub extern "C" fn` ABI checks.
- Classic TDD regression witness emitter (`generate_tdd_witness()`), 7-Law Release FSM (`LAW_01..LAW_07`), SHA-256 receipts, CLI, and 8-tool Stdio MCP server.
