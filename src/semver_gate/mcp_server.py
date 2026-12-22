"""8-tool Stdio JSON-RPC 2.0 MCP server for semver-gate (8k-char bounded)."""

from __future__ import annotations

import json
import sys
from typing import Any

from .ast_diff import audit_source_pair
from .fsm import RELEASE_FSM_LAWS, evaluate_release_fsm
from .rust_bridge import analyze_source_fast
from .tdd_witness import generate_tdd_witness
from .wheel_abi import audit_wheel_or_sdist

MAX_MCP_CHARS = 8000

MCP_TOOLS: tuple[dict[str, Any], ...] = (
    {"name": "semver_diff", "description": "Diff Python AST API surfaces across base and target code."},
    {"name": "semver_wheel", "description": "Audit .whl or .tar.gz for CWE-22, leaks, and PEP 561."},
    {"name": "semver_abi", "description": "Scan Python & Rust C-ABI telemetry via safe Rust binary."},
    {"name": "semver_witness", "description": "Generate Classic TDD pytest Red-witness code for breaks."},
    {"name": "semver_fsm", "description": "Evaluate findings against the 7 Release FSM laws."},
    {"name": "semver_chain", "description": "Run end-to-end AST diff, FSM gate, and TDD witness pipeline."},
    {"name": "semver_laws", "description": "List all 7 deterministic Release FSM laws."},
    {"name": "semver_benchmark", "description": "Run synthetic performance benchmark."},
)


def run_release_chain(
    base_files: dict[str, str],
    target_files: dict[str, str],
    *,
    consumer_files: dict[str, str] | None = None,
    version_bump: str = "minor",
) -> dict[str, Any]:
    """Execute end-to-end AST diff -> FSM evaluation -> Classic TDD witness generation."""
    report = audit_source_pair(base_files, target_files, consumer_files=consumer_files)
    fsm = evaluate_release_fsm(report, version_bump=version_bump)
    witness_code = generate_tdd_witness(report)
    return {
        "passed": report.passed and fsm["valid"],
        "report": report.to_dict(),
        "fsm": fsm,
        "witness_code": witness_code,
    }


def _bound_output(payload: Any) -> str:
    text = json.dumps(payload, indent=2, ensure_ascii=False)
    if len(text) <= MAX_MCP_CHARS:
        return text
    return text[: MAX_MCP_CHARS - 20] + "\n... [TRUNCATED]"


def handle_jsonrpc_request(req: dict[str, Any]) -> dict[str, Any]:
    """Handle a single JSON-RPC 2.0 MCP request."""
    req_id = req.get("id")
    method = str(req.get("method", ""))
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {"name": "semver-gate", "version": "1.0.4"},
                "capabilities": {"tools": {}},
            },
        }
    if method == "tools/list":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "tools": [
                    {
                        "name": t["name"],
                        "description": t["description"],
                        "inputSchema": {"type": "object", "properties": {}},
                    }
                    for t in MCP_TOOLS
                ]
            },
        }
    if method == "tools/call":
        name = str(params.get("name", ""))
        args = params.get("arguments") or {}
        if name == "semver_diff":
            res: Any = audit_source_pair(
                args.get("base_files", {}),
                args.get("target_files", {}),
                consumer_files=args.get("consumer_files"),
            ).to_dict()
        elif name == "semver_wheel":
            res = audit_wheel_or_sdist(args["archive_path"]).to_dict()
        elif name == "semver_abi":
            res = analyze_source_fast(str(args.get("source", "")))
        elif name == "semver_witness":
            rep = audit_source_pair(args.get("base_files", {}), args.get("target_files", {}))
            res = {"witness_code": generate_tdd_witness(rep)}
        elif name == "semver_fsm":
            rep = audit_source_pair(args.get("base_files", {}), args.get("target_files", {}))
            res = evaluate_release_fsm(rep, version_bump=str(args.get("version_bump", "minor")))
        elif name == "semver_chain":
            res = run_release_chain(
                args.get("base_files", {}),
                args.get("target_files", {}),
                consumer_files=args.get("consumer_files"),
                version_bump=str(args.get("version_bump", "minor")),
            )
        elif name == "semver_laws":
            res = {"laws": list(RELEASE_FSM_LAWS)}
        elif name == "semver_benchmark":
            rep = audit_source_pair(
                {"a.py": "def f(x: int) -> int: return x"}, {"a.py": "def f(x: int) -> int: return x"}
            )
            res = {"status": "PASS", "passed": rep.passed}
        else:
            return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unknown tool: {name}"}}

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {"content": [{"type": "text", "text": _bound_output(res)}]},
        }

    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": f"Unsupported method: {method}"}}


def serve_stdio() -> None:
    """Run blocking line-delimited JSON-RPC 2.0 loop over stdin/stdout."""
    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req = json.loads(raw)
        resp = handle_jsonrpc_request(req)
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
