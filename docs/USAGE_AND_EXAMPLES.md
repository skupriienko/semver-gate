# Usage and Examples

`semver-gate` validates Python API contracts, wheel/sdist archives, and Rust C-ABI exports before release.

## Python API

### 1. AST Contract Diff + 7-Law Release FSM

```python
from semver_gate import audit_source_pair, evaluate_release_fsm, generate_tdd_witness

base = {"pkg/api.py": "def fetch(url: str, timeout: int = 10) -> str:\n    return url\n"}
target = {"pkg/api.py": "def fetch(url: str) -> str:\n    return url\n"}

report = audit_source_pair(base, target)
fsm = evaluate_release_fsm(report, version_bump="minor")
print(fsm["verdict"], fsm["violated_laws"])
print(generate_tdd_witness(report))
```

### 2. In-Memory Wheel & Sdist Security Audit

`audit_wheel_or_sdist()` inspects `.whl` and `.tar.gz` archives without extracting to disk, flagging:
- `SG_ZIP_SLIP` (`CWE-22` path traversal entries)
- `SG_SECRET_FILE_LEAK` (`.env`, `.bak`, `.sql`, `.pem`, `.key`, `AGENTS.md`, etc.)
- `SG_PEP561_MISSING` (missing `py.typed` marker)
- `SG_REQUIRES_PYTHON_BUMP` & `SG_CORE_DEP_ADDED` (via `pyproject.toml` delta)
- `SG_ABI_SYMBOL_REMOVED` (Rust C-ABI symbol drops)

### 3. Pure Safe Rust Telemetry Scanner

`semver_gate.rust_core.analyze_source_fast()` dispatches to the `#![forbid(unsafe_code)]` `semver-gate-rs` binary when available (supporting one-shot stdin, `--version`, and `--worker` persistent pipe), with a 1:1 pure-Python fallback in `semver_gate.rust_core.fallback`.

## CLI Reference

```bash
semver-gate diff ./base_src ./target_src --json
semver-gate wheel ./dist/mypkg-1.0.0-py3-none-any.whl --json
semver-gate abi ./rust/src/lib.rs
semver-gate witness ./base_src ./target_src
semver-gate fsm ./base_src ./target_src --bump minor
semver-gate chain ./base_src ./target_src
semver-gate benchmark
semver-gate mcp
```

See [examples/](../examples/README.md) for runnable end-to-end scripts.
