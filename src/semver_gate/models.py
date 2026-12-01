"""Typed data models for semver-gate findings and reports."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Literal

Severity = Literal[
    "BREAKING",
    "BEHAVIORAL_SHIFT",
    "TEST_MOCK_BREAK",
    "TYPECHECK_BREAK",
    "SECURITY_BLOCK",
    "ABI_BREAK",
    "SAFE_ADDITION",
]


@dataclass(frozen=True, slots=True)
class ContractFinding:
    """Single contract, packaging, security, or ABI finding."""

    code: str
    severity: Severity
    surface: str
    symbol: str
    message: str
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "surface": self.surface,
            "symbol": self.symbol,
            "message": self.message,
            "remediation": self.remediation,
        }


@dataclass(frozen=True, slots=True)
class ContractReport:
    """Aggregated audit report across one or more contract surfaces."""

    findings: tuple[ContractFinding, ...] = field(default_factory=tuple)
    metadata: dict[str, Any] = field(default_factory=dict)

    @property
    def blocking_severities(self) -> frozenset[str]:
        return frozenset({"BREAKING", "TEST_MOCK_BREAK", "SECURITY_BLOCK", "ABI_BREAK"})

    @property
    def passed(self) -> bool:
        return not any(f.severity in self.blocking_severities for f in self.findings)

    @property
    def breaking_count(self) -> int:
        return sum(1 for f in self.findings if f.severity in self.blocking_severities)

    def to_dict(self) -> dict[str, Any]:
        return {
            "passed": self.passed,
            "breaking_count": self.breaking_count,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
            "metadata": self.metadata,
        }
