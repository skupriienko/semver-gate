"""Real-world release pipeline: in-memory wheel audit, C-ABI delta, and MCP tool call."""

from __future__ import annotations

import io
import json
import tempfile
import zipfile
from pathlib import Path

from semver_gate import audit_wheel_or_sdist, evaluate_release_fsm
from semver_gate.mcp_server import handle_jsonrpc_request


def _build_demo_wheel(path: Path) -> None:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("demo/__init__.py", "__version__ = '1.2.0'\n")
        zf.writestr("demo/py.typed", "")
        zf.writestr("demo-1.2.0.dist-info/METADATA", "Metadata-Version: 2.1\nName: demo\nVersion: 1.2.0\n")
    path.write_bytes(buf.getvalue())


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        whl = Path(tmp) / "demo-1.2.0-py3-none-any.whl"
        _build_demo_wheel(whl)
        report = audit_wheel_or_sdist(
            whl,
            base_rust_source='#[no_mangle]\npub extern "C" fn fast_scan() -> i32 { 0 }\n',
            target_rust_source='#[no_mangle]\npub extern "C" fn fast_scan() -> i32 { 0 }\n',
        )
        fsm = evaluate_release_fsm(report, version_bump="minor")
        print(f"wheel_passed={report.passed} fsm_verdict={fsm['verdict']} sha256={fsm['sha256'][:16]}...")

    resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    tools = [t["name"] for t in resp["result"]["tools"]]
    print("mcp_tools=", json.dumps(tools))


if __name__ == "__main__":
    main()
