"""Property-based tests using Hypothesis for semver_gate invariants."""

from __future__ import annotations

import ast

from hypothesis import given, settings
from hypothesis import strategies as st

from semver_gate.fsm import evaluate_release_fsm
from semver_gate.models import ContractFinding, ContractReport
from semver_gate.rust_core import analyze_source_python, analyze_source_rust
from semver_gate.tdd_witness import generate_tdd_witness


@given(st.text(max_size=400))
@settings(max_examples=40)
def test_python_rust_scanner_parity_property(source: str) -> None:
    py_res = analyze_source_python(source)
    rs_res = analyze_source_rust(source)
    assert py_res["bytes"] == len(source.encode("utf-8"))
    if rs_res is not None:
        assert rs_res["bytes"] == py_res["bytes"]
        assert rs_res["py_defs"] == py_res["py_defs"]
        assert rs_res["py_classes"] == py_res["py_classes"]
        assert rs_res["extern_c_fns"] == py_res["extern_c_fns"]


@given(
    st.lists(
        st.tuples(
            st.sampled_from(["SG_PARAM_REMOVED", "SG_ZIP_SLIP", "SG_PEP561_MISSING", "SG_SAFE_ADDITION"]),
            st.sampled_from(["BREAKING", "SECURITY_BLOCK", "TYPECHECK_BREAK", "SAFE"]),
            st.text(min_size=1, max_size=24),
        ),
        max_size=5,
    ),
    st.sampled_from(["patch", "minor", "major"]),
)
@settings(max_examples=30)
def test_fsm_receipt_and_witness_syntax_property(
    items: list[tuple[str, str, str]],
    bump: str,
) -> None:
    findings = tuple(
        ContractFinding(
            code=code,
            severity=sev,  # type: ignore[arg-type]
            surface="api",
            symbol=sym,
            message=f"{code}:{sym}",
            remediation="fix",
        )
        for code, sev, sym in items
    )
    report = ContractReport(findings=findings)
    fsm_a = evaluate_release_fsm(report, version_bump=bump)
    fsm_b = evaluate_release_fsm(report, version_bump=bump)
    assert fsm_a["sha256"] == fsm_b["sha256"]
    assert fsm_a["knot_id"] == f"sg-{fsm_a['sha256'][:12]}"

    witness = generate_tdd_witness(report)
    ast.parse(witness)
