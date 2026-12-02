"""Classic TDD Red-witness generator for breaking contract findings."""

from __future__ import annotations

import json
import re

from .models import ContractReport


def _safe_test_name(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_]+", "_", raw).strip("_").lower()
    return cleaned or "contract_case"


def generate_tdd_witness(report: ContractReport) -> str:
    """Render deterministic pytest Red-witness tests for every blocking finding."""
    blocking = [f for f in report.findings if f.severity in report.blocking_severities]
    if not blocking:
        return (
            '"""Auto-generated semver-gate TDD witness (all contract surfaces green)."""\n\n'
            "def test_semver_contract_green() -> None:\n"
            "    assert True\n"
        )

    lines = [
        '"""Auto-generated Classic TDD Red-witness for semver-gate findings."""',
        "",
        "import pytest",
        "",
    ]
    for idx, finding in enumerate(blocking, 1):
        fn_name = f"test_witness_{idx}_{_safe_test_name(finding.code)}_{_safe_test_name(finding.symbol)}"
        doc = json.dumps(f"{finding.severity}: {finding.message}", ensure_ascii=False)
        lines.extend(
            [
                f"def {fn_name}() -> None:",
                f"    {doc}",
                f"    pytest.fail({finding.message!r})",
                "",
            ]
        )
    return "\n".join(lines)
