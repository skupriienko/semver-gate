# Changelog

## [1.0.4] - 2026-12-22

- Sync rust/Cargo.toml to 1.0.4 and align CLI/MCP version parity.

## [1.0.3] - 2026-12-19

### Changed
- Fixed CI matrix expressions, `atheris` fuzz import handling, and Rust release build workflow, and standardized pre-commit v4 hygiene gates.

## [1.0.2] - 2026-12-12

### Changed
- Standardized CI matrix, packaging floors, 5-tier smoke tests, and release hygiene.

## [1.0.1] - 2026-12-08

### Added
- `docs/spec.md` technical specification covering the 6 audited contract surfaces, 7-Law Release FSM, Classic TDD witness emitter, `semver-gate-rs` scanner, and 8-tool MCP server.
- `maintainers` metadata and pain-first description in `pyproject.toml`.

### Changed
- Updated `README.md` with version badge (`1.0.1`), `## Technical Architecture & Specialist Reference`, and `## Maintainer` sections.
- Verified `cargo test` (2 passed), `pytest -q` (15 passed), CLI subcommands, and `examples/*.py` on `gemini-env`.

## [1.0.0] - 2026-12-01

- Initial release of `semver-gate` (Python 3.10–3.14 + `#![forbid(unsafe_code)]` Rust scanner `semver-gate-rs`, zero runtime dependencies).
- Six-surface AST & packaging contract auditing: AST signatures, PEP 562 lazy submodules, `__slots__` instance-mocking parity, `mock.patch` targets, exception MRO, `.whl`/`.tar.gz` security (zip-slip `CWE-22`, secret leaks `CWE-200`, PEP 561 `py.typed`, PEP 770 SBOM), `pyproject.toml` floors, and `pub extern "C" fn` ABI checks.
- Classic TDD regression witness emitter (`generate_tdd_witness()`), 7-Law Release FSM (`LAW_01..LAW_07`), SHA-256 receipts, CLI, and 8-tool Stdio MCP server.
