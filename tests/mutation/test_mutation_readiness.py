"""Mutation-readiness tests for semver_gate."""

from __future__ import annotations

from pathlib import Path

import tomllib

from semver_gate.fsm import evaluate_release_fsm
from semver_gate.models import ContractFinding, ContractReport
from semver_gate.tdd_witness import generate_tdd_witness


def test_mutmut_configuration_present() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    mut_cfg = data["tool"]["mutmut"]
    assert "src/semver_gate/fsm.py" in mut_cfg["paths_to_mutate"]
    assert "src/semver_gate/tdd_witness.py" in mut_cfg["paths_to_mutate"]


def test_mutation_boundary_assertions_fsm_and_witness() -> None:
    report_break = ContractReport(
        findings=(
            ContractFinding(
                code="SG_PARAM_REMOVED",
                severity="BREAKING",
                surface="ast",
                symbol="pkg.api.fn",
                message="Param removed",
                remediation="Restore param",
            ),
        )
    )
    minor_fsm = evaluate_release_fsm(report_break, version_bump="minor")
    patch_fsm = evaluate_release_fsm(report_break, version_bump="patch")
    major_fsm = evaluate_release_fsm(report_break, version_bump="major")

    assert minor_fsm["valid"] is False
    assert patch_fsm["valid"] is False
    assert major_fsm["valid"] is True
    assert minor_fsm["verdict"] == "BLOCK"
    assert major_fsm["verdict"] == "PASS"
    assert minor_fsm["laws_checked"][0] == "LAW_01_NO_ARCHIVE_TRAVERSAL"
    assert minor_fsm["laws_checked"][-1] == "LAW_07_DETERMINISTIC_RECEIPT"

    witness = generate_tdd_witness(report_break)
    assert "import pytest" in witness
    assert "def test_witness_1_sg_param_removed_pkg_api_fn()" in witness
    assert "BREAKING: Param removed" in witness
