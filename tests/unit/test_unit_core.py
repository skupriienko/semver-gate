"""Unit tests for semver_gate core modules (FSM, TDD witness, rust_core, wheel_abi)."""

from __future__ import annotations

import ast
import json
import subprocess

from semver_gate.fsm import RELEASE_FSM_LAWS, evaluate_release_fsm
from semver_gate.models import ContractFinding, ContractReport
from semver_gate.rust_core import (
    _find_rust_binary,
    analyze_source_fast,
    analyze_source_python,
    analyze_source_rust,
)
from semver_gate.tdd_witness import _safe_test_name, generate_tdd_witness


def _finding(code: str, severity: str, symbol: str = "pkg.fn") -> ContractFinding:
    return ContractFinding(
        code=code,
        severity=severity,
        surface="api",
        symbol=symbol,
        message=f"Regression {code} on {symbol}",
        remediation="Fix contract",
    )


def test_fsm_evaluates_all_seven_laws_and_major_bypass() -> None:
    assert len(RELEASE_FSM_LAWS) == 7

    clean = ContractReport(findings=())
    res_clean = evaluate_release_fsm(clean, version_bump="minor")
    assert res_clean["valid"] is True
    assert res_clean["verdict"] == "PASS"
    assert res_clean["violated_laws"] == []
    assert res_clean["knot_id"].startswith("sg-")
    assert len(res_clean["sha256"]) == 64

    all_bad = ContractReport(
        findings=(
            _finding("SG_ZIP_SLIP", "SECURITY_BLOCK"),
            _finding("SG_PARAM_REMOVED", "BREAKING"),
            _finding("SG_MOCK_TARGET_MISSING", "TEST_MOCK_BREAK"),
            _finding("SG_PEP561_MISSING", "TYPECHECK_BREAK"),
            _finding("SG_SECRET_FILE_LEAK", "SECURITY_BLOCK"),
            _finding("SG_ABI_SYMBOL_REMOVED", "ABI_BREAK"),
        )
    )
    res_minor = evaluate_release_fsm(all_bad, version_bump="minor")
    assert res_minor["valid"] is False
    assert res_minor["verdict"] == "BLOCK"
    assert set(res_minor["violated_laws"]) == {
        "LAW_01_NO_ARCHIVE_TRAVERSAL",
        "LAW_02_ZERO_BREAKING_MINOR",
        "LAW_03_MOCK_PARITY_PRESERVED",
        "LAW_04_PEP561_TYPED_MARKER",
        "LAW_05_ZERO_SECRET_LEAKS",
        "LAW_06_ABI_SYMBOLS_STABLE",
    }

    breaking_only = ContractReport(findings=(_finding("SG_PARAM_REMOVED", "BREAKING"),))
    res_major = evaluate_release_fsm(breaking_only, version_bump="major")
    assert res_major["valid"] is True
    assert "LAW_02_ZERO_BREAKING_MINOR" not in res_major["violated_laws"]


def test_tdd_witness_renders_valid_pytest_for_green_and_blocking() -> None:
    assert _safe_test_name("pkg.Client::send") == "pkg_client_send"
    assert _safe_test_name("!!!") == "contract_case"

    green_code = generate_tdd_witness(ContractReport(findings=()))
    assert "test_semver_contract_green" in green_code
    ast.parse(green_code)

    non_blocking = ContractReport(findings=(_finding("SG_SAFE_ADDITION", "SAFE"),))
    assert "test_semver_contract_green" in generate_tdd_witness(non_blocking)

    blocking = ContractReport(
        findings=(
            _finding("SG_PARAM_REMOVED", "BREAKING", "pkg.fetch"),
            _finding("SG_ZIP_SLIP", "SECURITY_BLOCK", "../evil.py"),
        )
    )
    red_code = generate_tdd_witness(blocking)
    ast.parse(red_code)
    assert "test_witness_1_sg_param_removed_pkg_fetch" in red_code
    assert "test_witness_2_sg_zip_slip_evil_py" in red_code
    assert "pytest.fail(" in red_code


def test_rust_core_fallback_and_worker_parity() -> None:
    sample = "class Foo:\n    __slots__ = ('a',)\n    def bar(self):\n        pass\n"
    py_res = analyze_source_python(sample)
    assert py_res["backend"] == "python"
    assert py_res["py_classes"] == 1
    assert py_res["py_defs"] == 1
    assert py_res["slots_hits"] == 1

    fast_py = analyze_source_fast(sample, prefer_rust=False)
    assert fast_py == py_res

    bin_path = _find_rust_binary()
    if bin_path is not None:
        rs_res = analyze_source_rust(sample)
        assert rs_res is not None
        assert rs_res["backend"] == "rust"
        for key in ("bytes", "lines", "py_defs", "py_classes", "slots_hits", "extern_c_fns"):
            assert rs_res[key] == py_res[key]

        ver_proc = subprocess.run([str(bin_path), "--version"], capture_output=True, text=True, check=True, timeout=5)
        assert "semver-gate-rs" in ver_proc.stdout

        worker_proc = subprocess.run(
            [str(bin_path), "--worker"],
            input=json.dumps(sample) + "\n",
            capture_output=True,
            text=True,
            check=True,
            timeout=5,
        )
        worker_out = json.loads(worker_proc.stdout.strip())
        assert worker_out == rs_res
