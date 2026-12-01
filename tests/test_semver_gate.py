"""Classic TDD Red-witness & integration suite for semver-gate."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

from semver_gate import (
    audit_source_pair,
    audit_wheel_or_sdist,
    evaluate_release_fsm,
    generate_tdd_witness,
    run_release_chain,
)
from semver_gate.mcp_server import handle_jsonrpc_request
from semver_gate.rust_bridge import analyze_source_python, analyze_source_rust


def _make_wheel_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def _make_sdist_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in entries.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            tf.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_ast_diff_detects_breaking_behavioral_slots_pep562_mock_and_safe() -> None:
    base_files = {
        "mypkg/__init__.py": (
            "from .core import Client, CustomError\n"
            "__all__ = ['Client', 'CustomError']\n"
            "def __getattr__(name):\n"
            "    if name == 'sub':\n"
            "        import importlib\n"
            "        return importlib.import_module('.sub', __name__)\n"
            "    raise AttributeError(name)\n"
        ),
        "mypkg/core.py": (
            "class BaseErr(Exception): pass\n"
            "class CustomError(BaseErr): pass\n"
            "class Client:\n"
            "    def __init__(self, timeout: float = 30.0, retries: int = 3) -> None:\n"
            "        self.timeout = timeout\n"
            "        self.retries = retries\n"
            "    def send(self, payload: dict, dry_run: bool = False) -> dict:\n"
            "        return {'ok': True}\n"
        ),
    }
    target_files = {
        "mypkg/__init__.py": (
            "from .core import Client, CustomError\n"
            "__all__ = ['Client', 'CustomError']\n"
        ),
        "mypkg/core.py": (
            "class CustomError(RuntimeError): pass\n"
            "class Client:\n"
            "    __slots__ = ('timeout',)\n"
            "    def __init__(self, timeout: float = 5.0) -> None:\n"
            "        self.timeout = timeout\n"
            "    def send(self, payload: dict, dry_run: bool = False, *, strict: bool = False) -> dict:\n"
            "        return {'ok': True}\n"
        ),
    }
    consumer_files = {
        "tests/test_app.py": (
            "from unittest.mock import patch\n"
            "with patch('mypkg.core.Client') as m:\n"
            "    pass\n"
        )
    }

    report = audit_source_pair(base_files, target_files, consumer_files=consumer_files)
    severities = {f.severity for f in report.findings}
    codes = {f.code for f in report.findings}

    assert "BREAKING" in severities
    assert "BEHAVIORAL_SHIFT" in severities
    assert "TEST_MOCK_BREAK" in severities
    assert "SG_PARAM_REMOVED" in codes
    assert "SG_DEFAULT_CHANGED" in codes
    assert "SG_PEP562_MISSING" in codes
    assert "SG_SLOTS_NO_DICT" in codes
    assert "SG_MRO_NARROWED" in codes
    assert report.passed is False


def test_ast_diff_safe_addition_passes() -> None:
    base = {"pkg/mod.py": "def run(x: int) -> int:\n    return x\n"}
    target = {"pkg/mod.py": "def run(x: int, *, verbose: bool = False) -> int:\n    return x\n"}
    report = audit_source_pair(base, target)
    assert report.passed is True
    assert any(f.code == "SG_SAFE_ADDITION" for f in report.findings)


def test_wheel_and_sdist_security_pep561_pep770_and_abi(tmp_path: Path) -> None:
    bad_whl = tmp_path / "demo-1.2.0-py3-none-any.whl"
    bad_whl.write_bytes(
        _make_wheel_bytes(
            {
                "demo/__init__.py": b"__version__ = '1.2.0'\n",
                "../evil.py": b"print('zip-slip')\n",
                ".env": b"SECRET=123\n",
                "demo-1.2.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: demo\nVersion: 1.2.0\n",
            }
        )
    )

    report = audit_wheel_or_sdist(bad_whl)
    codes = {f.code for f in report.findings}
    assert "SG_ZIP_SLIP" in codes
    assert "SG_SECRET_FILE_LEAK" in codes
    assert "SG_PEP561_MISSING" in codes
    assert report.passed is False

    good_whl = tmp_path / "good-1.0.0-py3-none-any.whl"
    good_whl.write_bytes(
        _make_wheel_bytes(
            {
                "good/__init__.py": b"__version__ = '1.0.0'\n",
                "good/py.typed": b"",
                "good-1.0.0.dist-info/METADATA": b"Metadata-Version: 2.1\nName: good\nVersion: 1.0.0\n",
                "good-1.0.0.dist-info/sboms/sbom.spdx.json": b"{}",
            }
        )
    )
    good_report = audit_wheel_or_sdist(good_whl)
    assert good_report.passed is True

    sdist = tmp_path / "demo-1.2.0.tar.gz"
    sdist.write_bytes(
        _make_sdist_bytes(
            {
                "demo-1.2.0/pyproject.toml": (
                    b'[project]\nname = "demo"\nversion = "1.2.0"\n'
                    b'requires-python = ">=3.12"\ndependencies = ["httpx"]\n'
                ),
                "demo-1.2.0/AGENTS.md": b"# secret ai config\n",
            }
        )
    )
    sdist_report = audit_wheel_or_sdist(
        sdist,
        base_pyproject='[project]\nname = "demo"\nversion = "1.1.0"\nrequires-python = ">=3.10"\ndependencies = []\n',
        base_rust_source='#[no_mangle]\npub extern "C" fn fast_scan() -> i32 { 0 }\n',
        target_rust_source="// removed C ABI fn\n",
    )
    sdist_codes = {f.code for f in sdist_report.findings}
    assert "SG_REQUIRES_PYTHON_BUMP" in sdist_codes
    assert "SG_CORE_DEP_ADDED" in sdist_codes
    assert "SG_SECRET_FILE_LEAK" in sdist_codes
    assert "SG_ABI_SYMBOL_REMOVED" in sdist_codes


def test_tdd_witness_fsm_rust_parity_and_chain() -> None:
    base = {"pkg/api.py": "def fetch(url: str, timeout: int = 10) -> str:\n    return url\n"}
    target = {"pkg/api.py": "def fetch(url: str) -> str:\n    return url\n"}
    report = audit_source_pair(base, target)
    witness_code = generate_tdd_witness(report)
    assert "def test_" in witness_code
    assert "timeout" in witness_code

    fsm = evaluate_release_fsm(report)
    assert fsm["valid"] is False
    assert "LAW_02_ZERO_BREAKING_MINOR" in fsm["violated_laws"]
    assert len(fsm["sha256"]) == 64

    chain = run_release_chain(base, target, version_bump="minor")
    assert chain["passed"] is False
    assert chain["fsm"]["valid"] is False
    assert len(chain["witness_code"]) > 20

    sample_src = (
        "#[no_mangle]\n"
        'pub extern "C" fn gate_eval() -> i32 { 1 }\n'
        "def helper():\n    pass\n"
    )
    py_metrics = analyze_source_python(sample_src)
    rs_metrics = analyze_source_rust(sample_src)
    assert py_metrics["extern_c_fns"] == 1
    assert py_metrics["py_defs"] == 1
    if rs_metrics is not None:
        assert rs_metrics["extern_c_fns"] == py_metrics["extern_c_fns"]
        assert rs_metrics["py_defs"] == py_metrics["py_defs"]


def test_mcp_server_and_cli_contract() -> None:
    init_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
    assert init_resp["result"]["serverInfo"]["name"] == "semver-gate"

    list_resp = handle_jsonrpc_request({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = list_resp["result"]["tools"]
    assert len(tools) == 8

    call_resp = handle_jsonrpc_request(
        {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "semver_fsm",
                "arguments": {"base_files": {"a.py": "def f(x): pass"}, "target_files": {"a.py": "def f(x): pass"}},
            },
        }
    )
    payload_text = call_resp["result"]["content"][0]["text"]
    assert len(payload_text) <= 8000
    parsed = json.loads(payload_text)
    assert parsed["valid"] is True

    proc = subprocess.run(
        [sys.executable, "-m", "semver_gate.cli", "benchmark"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0
    assert "PASS" in proc.stdout
