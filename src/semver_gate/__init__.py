"""semver-gate: Zero-dependency Python + Pure Safe Rust API Contract & Wheel Security Gate."""

from __future__ import annotations

from .ast_diff import audit_source_pair, parse_module_surface
from .fsm import RELEASE_FSM_LAWS, evaluate_release_fsm
from .mcp_server import run_release_chain
from .models import ContractFinding, ContractReport, Severity
from .rust_bridge import analyze_source_fast, analyze_source_python, analyze_source_rust
from .tdd_witness import generate_tdd_witness
from .wheel_abi import audit_wheel_or_sdist

__version__ = "1.0.1"

__all__ = [
    "RELEASE_FSM_LAWS",
    "ContractFinding",
    "ContractReport",
    "Severity",
    "__version__",
    "analyze_source_fast",
    "analyze_source_python",
    "analyze_source_rust",
    "audit_source_pair",
    "audit_wheel_or_sdist",
    "evaluate_release_fsm",
    "generate_tdd_witness",
    "parse_module_surface",
    "run_release_chain",
]
