"""Integration tests for semver_gate end-to-end pipeline, CLI, and MCP server."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from semver_gate import run_release_chain
from semver_gate.mcp_server import handle_jsonrpc_request


def test_end_to_end_chain_and_cli_diff(tmp_path: Path) -> None:
    base_dir = tmp_path / "base"
    target_dir = tmp_path / "target"
    base_dir.mkdir()
    target_dir.mkdir()

    (base_dir / "api.py").write_text(
        "def connect(host: str, port: int = 443) -> str:\n    return host\n", encoding="utf-8"
    )
    (target_dir / "api.py").write_text(
        "def connect(host: str, port: int = 443, *, tls: bool = True) -> str:\n    return host\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, "-m", "semver_gate.cli", "diff", str(base_dir), str(target_dir), "--json"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0
    payload = json.loads(proc.stdout)
    assert payload["passed"] is True

    chain = run_release_chain(
        {"api.py": "def connect(host: str, port: int = 443) -> str:\n    return host\n"},
        {"api.py": "def connect(host: str) -> str:\n    return host\n"},
        version_bump="minor",
    )
    assert chain["passed"] is False
    assert chain["fsm"]["verdict"] == "BLOCK"

    laws_resp = handle_jsonrpc_request(
        {"jsonrpc": "2.0", "id": 10, "method": "tools/call", "params": {"name": "semver_laws", "arguments": {}}}
    )
    laws_data = json.loads(laws_resp["result"]["content"][0]["text"])
    assert len(laws_data["laws"]) == 7
