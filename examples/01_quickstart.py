"""Quickstart example: AST diff, 7-law Release FSM, and Classic TDD witness generation."""

from __future__ import annotations

from semver_gate import audit_source_pair, evaluate_release_fsm, generate_tdd_witness


def main() -> None:
    base = {"pkg/api.py": "def fetch(url: str, timeout: int = 10) -> str:\n    return url\n"}
    target = {"pkg/api.py": "def fetch(url: str) -> str:\n    return url\n"}

    report = audit_source_pair(base, target)
    fsm = evaluate_release_fsm(report, version_bump="minor")
    witness = generate_tdd_witness(report)

    print(f"passed={report.passed} verdict={fsm['verdict']} knot={fsm['knot_id']}")
    print(f"violated_laws={fsm['violated_laws']}")
    print("--- TDD Witness ---")
    print(witness.strip())


if __name__ == "__main__":
    main()
