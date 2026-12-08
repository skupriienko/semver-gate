# Technical Specification: `semver-gate`

## 1. Purpose & Scope

`semver-gate` is a zero-dependency Python 3.10+ and pure safe Rust (`#![forbid(unsafe_code)]`) API contract, archive security, and release-gate engine. It detects breaking Python AST changes, PEP 562 lazy-import regressions, `__slots__` mocking breaks, wheel/sdist security defects, and Rust C-ABI symbol drops prior to package publication.

## 2. Core Data Model (`src/semver_gate/models.py`)

| Symbol | Kind | Role |
| :--- | :--- | :--- |
| `Severity` | Enum | Finding severity (`BREAKING`, `WARNING`, `INFO`). |
| `ContractFinding` | Dataclass | Individual contract violation with rule code (`SG_*`), symbol, and message. |
| `ContractReport` | Dataclass | Aggregated audit result (`passed`, `findings`, summary counts). |

## 3. Audited Contract Surfaces

1. **Python AST & Runtime Parity (`src/semver_gate/ast_diff.py`):**
   - `parse_module_surface()`, `audit_source_pair()`: compares `FuncSig` / `ClassSig` / `ModuleSurface` across base and target sources.
   - Detects removed functions/classes/methods, removed or reordered parameters, sync/async flips, default-value changes, PEP 562 `__getattr__` removals, `__slots__` without `__dict__`, `mock.patch` target breaks, and narrowed exception MROs.
2. **Wheel, Sdist & C-ABI Security (`src/semver_gate/wheel_abi.py`):**
   - `audit_wheel_or_sdist()`: inspects `.whl` and `.tar.gz` archives strictly in memory (`zipfile`, `tarfile`), flagging zip-slip `../` paths (`SG_ZIP_SLIP`, CWE-22), leaked sensitive files (`.env`, `.bak`, `.sql`, `.pem`, `.key`, `AGENTS.md`; `SG_SECRET_FILE_LEAK`, CWE-200), and missing `py.typed` (`SG_PEP561_MISSING`).
   - Audits `pyproject.toml` deltas (`requires-python` bumps, added core dependencies) and Rust `pub extern "C" fn` / `#[no_mangle]` symbol removals (`SG_ABI_SYMBOL_REMOVED`).

## 4. Release FSM & Classic TDD Witness

- **7-Law Release FSM (`src/semver_gate/fsm.py`):** `evaluate_release_fsm(report, version_bump=...)` enforces `RELEASE_FSM_LAWS` (`LAW_01..LAW_07`) and emits `PASS` / `BLOCK` verdicts with deterministic SHA-256 receipt knots.
- **TDD Witness Emitter (`src/semver_gate/tdd_witness.py`):** `generate_tdd_witness(report)` generates failing `pytest` test functions (`test_witness_*`) for each breaking finding.

## 5. Pure Safe Rust Scanner (`rust/src/lib.rs`, `semver-gate-rs`)

- Compiled with `#![forbid(unsafe_code)]` and zero external crate dependencies.
- Public API: `scan_source(input: &str) -> SourceTelemetry`, `to_json(t: &SourceTelemetry) -> String`.
- `src/semver_gate/rust_bridge.py` (`analyze_source_fast`, `analyze_source_python`, `analyze_source_rust`) dispatches to `semver-gate-rs` via `subprocess.run(..., shell=False, timeout=5.0)` with a 1:1 Python fallback.

## 6. CLI & Stdio MCP Server (`cli.py`, `mcp_server.py`)

- **CLI:** `diff`, `wheel`, `abi`, `witness`, `fsm`, `chain`, `benchmark`, `mcp`.
- **MCP Server:** Stdio JSON-RPC 2.0 (`serve_stdio()`, `handle_jsonrpc_request()`, `run_release_chain()`) exposing 8 tools (`semver_diff`, `semver_wheel`, `semver_abi`, `semver_witness`, `semver_fsm`, `semver_chain`, `semver_laws`, `semver_benchmark`) bounded to `<= 8,000` chars per response.
