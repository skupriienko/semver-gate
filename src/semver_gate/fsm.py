"""7-Law Release Contract FSM and SHA-256 receipt sealer."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .models import ContractReport

RELEASE_FSM_LAWS = (
    "LAW_01_NO_ARCHIVE_TRAVERSAL",
    "LAW_02_ZERO_BREAKING_MINOR",
    "LAW_03_MOCK_PARITY_PRESERVED",
    "LAW_04_PEP561_TYPED_MARKER",
    "LAW_05_ZERO_SECRET_LEAKS",
    "LAW_06_ABI_SYMBOLS_STABLE",
    "LAW_07_DETERMINISTIC_RECEIPT",
)


def evaluate_release_fsm(report: ContractReport, *, version_bump: str = "minor") -> dict[str, Any]:
    """Evaluate a ContractReport against the 7 Release Laws and mint a SHA-256 receipt."""
    violated: list[str] = []
    codes = {f.code for f in report.findings}
    severities = {f.severity for f in report.findings}

    if "SG_ZIP_SLIP" in codes:
        violated.append("LAW_01_NO_ARCHIVE_TRAVERSAL")
    if version_bump != "major" and "BREAKING" in severities:
        violated.append("LAW_02_ZERO_BREAKING_MINOR")
    if "TEST_MOCK_BREAK" in severities:
        violated.append("LAW_03_MOCK_PARITY_PRESERVED")
    if "SG_PEP561_MISSING" in codes:
        violated.append("LAW_04_PEP561_TYPED_MARKER")
    if "SG_SECRET_FILE_LEAK" in codes:
        violated.append("LAW_05_ZERO_SECRET_LEAKS")
    if "ABI_BREAK" in severities:
        violated.append("LAW_06_ABI_SYMBOLS_STABLE")

    valid = len(violated) == 0
    canonical_payload = json.dumps(
        {"valid": valid, "violated": violated, "report": report.to_dict()},
        sort_keys=True,
        separators=(",", ":"),
    )
    digest = hashlib.sha256(canonical_payload.encode("utf-8")).hexdigest()
    return {
        "valid": valid,
        "verdict": "PASS" if valid else "BLOCK",
        "version_bump": version_bump,
        "laws_checked": list(RELEASE_FSM_LAWS),
        "violated_laws": violated,
        "sha256": digest,
        "knot_id": f"sg-{digest[:12]}",
    }
