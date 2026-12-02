# Examples

Runnable scripts demonstrating `semver-gate` across API contract diffing, archive security, C-ABI checks, and benchmarking.

| Script | Description | Run |
| :--- | :--- | :--- |
| [01_quickstart.py](01_quickstart.py) | AST diff, 7-law Release FSM verdict, and Classic TDD witness | `python examples/01_quickstart.py` |
| [02_real_world_pipeline.py](02_real_world_pipeline.py) | In-memory `.whl` audit, Rust C-ABI delta, and MCP `tools/list` | `python examples/02_real_world_pipeline.py` |
| [03_edge_cases_and_benchmark.py](03_edge_cases_and_benchmark.py) | PEP 562, `__slots__`, MRO narrowing, Rust/Python parity, 50-module benchmark | `python examples/03_edge_cases_and_benchmark.py` |
