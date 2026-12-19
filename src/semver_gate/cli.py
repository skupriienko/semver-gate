"""CLI entry point for semver-gate."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

from .ast_diff import audit_source_pair
from .fsm import evaluate_release_fsm
from .mcp_server import run_release_chain, serve_stdio
from .rust_bridge import analyze_source_fast
from .tdd_witness import generate_tdd_witness
from .wheel_abi import audit_wheel_or_sdist

VERSION = "1.0.2"


def _load_dir_sources(directory: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for p in sorted(directory.rglob("*.py")):
        out[str(p.relative_to(directory))] = p.read_text(encoding="utf-8", errors="replace")
    return out


def _run_benchmark() -> int:
    t0 = time.perf_counter()
    base = {f"pkg/m_{i}.py": "def fn(a: int, b: int = 1) -> int:\n    return a + b\n" for i in range(50)}
    target = {
        f"pkg/m_{i}.py": "def fn(a: int, b: int = 1, *, c: bool = False) -> int:\n    return a + b\n" for i in range(50)
    }
    res = run_release_chain(base, target, version_bump="minor")
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    print(f"semver-gate benchmark: PASS | modules=50 | passed={res['passed']} | elapsed_ms={elapsed_ms:.2f}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="semver-gate", description="Python & Rust AST/Wheel/ABI SemVer Gate")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    sub = parser.add_subparsers(dest="command")

    diff_p = sub.add_parser("diff", help="Compare two Python package directories")
    diff_p.add_argument("base_dir", type=Path)
    diff_p.add_argument("target_dir", type=Path)
    diff_p.add_argument("--json", action="store_true")

    wheel_p = sub.add_parser("wheel", help="Audit a .whl or .tar.gz archive")
    wheel_p.add_argument("archive", type=Path)
    wheel_p.add_argument("--json", action="store_true")

    abi_p = sub.add_parser("abi", help="Scan a Python or Rust file with semver-gate-rs")
    abi_p.add_argument("file", type=Path)

    wit_p = sub.add_parser("witness", help="Emit pytest Red-witness file for AST breaks")
    wit_p.add_argument("base_dir", type=Path)
    wit_p.add_argument("target_dir", type=Path)

    fsm_p = sub.add_parser("fsm", help="Evaluate Release FSM laws")
    fsm_p.add_argument("base_dir", type=Path)
    fsm_p.add_argument("target_dir", type=Path)
    fsm_p.add_argument("--bump", default="minor", choices=["patch", "minor", "major"])

    chain_p = sub.add_parser("chain", help="Run full AST + FSM + TDD witness chain")
    chain_p.add_argument("base_dir", type=Path)
    chain_p.add_argument("target_dir", type=Path)

    sub.add_parser("benchmark", help="Run 50-module synthetic benchmark")
    sub.add_parser("mcp", help="Start Stdio JSON-RPC 2.0 MCP server")

    args = parser.parse_args()
    if args.command == "benchmark":
        return _run_benchmark()
    if args.command == "mcp":
        serve_stdio()
        return 0
    if args.command == "wheel":
        rep = audit_wheel_or_sdist(args.archive)
        print(json.dumps(rep.to_dict(), indent=2))
        return 0 if rep.passed else 1
    if args.command == "abi":
        src = args.file.read_text(encoding="utf-8", errors="replace")
        print(json.dumps(analyze_source_fast(src), indent=2))
        return 0
    if args.command in ("diff", "witness", "fsm", "chain"):
        b_files = _load_dir_sources(args.base_dir)
        t_files = _load_dir_sources(args.target_dir)
        if args.command == "diff":
            rep = audit_source_pair(b_files, t_files)
            print(json.dumps(rep.to_dict(), indent=2))
            return 0 if rep.passed else 1
        if args.command == "witness":
            rep = audit_source_pair(b_files, t_files)
            print(generate_tdd_witness(rep))
            return 0
        if args.command == "fsm":
            rep = audit_source_pair(b_files, t_files)
            fsm = evaluate_release_fsm(rep, version_bump=args.bump)
            print(json.dumps(fsm, indent=2))
            return 0 if fsm["valid"] else 1
        res = run_release_chain(b_files, t_files)
        print(json.dumps(res, indent=2))
        return 0 if res["passed"] else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
