"""In-memory wheel (.whl), sdist (.tar.gz), pyproject.toml, and C-ABI contract auditor."""

from __future__ import annotations

import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any

import tomllib

from .models import ContractFinding, ContractReport

_SENSITIVE_NAMES = frozenset({".env", ".env.local", "agents.md", "claude.md", "gemini.md", ".cursorrules"})
_SENSITIVE_EXTS = (".bak", ".old", ".sql", ".pem", ".key")
_EXTERN_C_RE = re.compile(r'pub\s+extern\s+"C"\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)')


def _is_unsafe_archive_member(name: str) -> bool:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or norm.startswith(".."):
        return True
    parts = [p for p in norm.split("/") if p]
    return ".." in parts


def _is_sensitive_member(name: str) -> bool:
    low = name.replace("\\", "/").lower()
    base = low.rsplit("/", 1)[-1]
    if base in _SENSITIVE_NAMES:
        return True
    return any(base.endswith(ext) for ext in _SENSITIVE_EXTS)


def _parse_py_floor(spec: str) -> tuple[int, int] | None:
    m = re.search(r"(\d+)\.(\d+)", spec)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)))


def _audit_pyproject_delta(base_toml: str, target_toml: str, findings: list[ContractFinding]) -> None:
    b_proj = tomllib.loads(base_toml).get("project", {})
    t_proj = tomllib.loads(target_toml).get("project", {})

    b_floor = _parse_py_floor(str(b_proj.get("requires-python", "")))
    t_floor = _parse_py_floor(str(t_proj.get("requires-python", "")))
    if b_floor and t_floor and t_floor > b_floor:
        findings.append(
            ContractFinding(
                code="SG_REQUIRES_PYTHON_BUMP",
                severity="BREAKING",
                surface="packaging",
                symbol="requires-python",
                message=f"Minimum Python version bumped from {b_floor} to {t_floor}.",
                remediation="Defer requires-python floor bumps to major releases.",
            )
        )

    b_deps = {str(d).split(">=")[0].split("==")[0].strip().lower() for d in b_proj.get("dependencies", [])}
    t_deps = {str(d).split(">=")[0].split("==")[0].strip().lower() for d in t_proj.get("dependencies", [])}
    added_deps = sorted(t_deps - b_deps)
    if added_deps:
        findings.append(
            ContractFinding(
                code="SG_CORE_DEP_ADDED",
                severity="BEHAVIORAL_SHIFT",
                surface="packaging",
                symbol="project.dependencies",
                message=f"New core runtime dependencies added: {added_deps}.",
                remediation="Move optional integrations into [project.optional-dependencies].",
            )
        )


def _audit_rust_abi_delta(base_rs: str, target_rs: str, findings: list[ContractFinding]) -> None:
    b_syms = set(_EXTERN_C_RE.findall(base_rs))
    t_syms = set(_EXTERN_C_RE.findall(target_rs))
    for removed in sorted(b_syms - t_syms):
        findings.append(
            ContractFinding(
                code="SG_ABI_SYMBOL_REMOVED",
                severity="ABI_BREAK",
                surface="c_abi",
                symbol=removed,
                message=f"Exported C-ABI symbol '{removed}' was removed from Rust library.",
                remediation=f"Restore #[no_mangle] pub extern \"C\" fn {removed} or bump major ABI version.",
            )
        )


def audit_wheel_or_sdist(
    archive_path: str | Path,
    *,
    base_pyproject: str | None = None,
    base_rust_source: str | None = None,
    target_rust_source: str | None = None,
) -> ContractReport:
    """Inspect .whl or .tar.gz in memory without disk extraction (CWE-22 safe)."""
    path = Path(archive_path)
    findings: list[ContractFinding] = []
    members: list[str] = []
    target_pyproject: str | None = None

    if path.suffix == ".whl" or path.name.endswith(".whl"):
        with zipfile.ZipFile(path, "r") as zf:
            members = [info.filename for info in zf.infolist()]
        has_py_typed = any(m.endswith("/py.typed") or m == "py.typed" for m in members)
        if not has_py_typed:
            findings.append(
                ContractFinding(
                    code="SG_PEP561_MISSING",
                    severity="TYPECHECK_BREAK",
                    surface="pep561",
                    symbol=path.name,
                    message="Wheel omits PEP 561 'py.typed' marker.",
                    remediation="Include 'py.typed' in [tool.setuptools.package-data].",
                )
            )
    elif path.name.endswith((".tar.gz", ".tgz")):
        with tarfile.open(path, "r:gz") as tf:
            for member in tf.getmembers():
                members.append(member.name)
                if member.name.endswith("pyproject.toml") and member.isfile():
                    f_obj = tf.extractfile(member)
                    if f_obj is not None:
                        target_pyproject = f_obj.read().decode("utf-8", errors="replace")
    else:
        raise ValueError(f"Unsupported archive format: {path.name}")

    for m in members:
        if _is_unsafe_archive_member(m):
            findings.append(
                ContractFinding(
                    code="SG_ZIP_SLIP",
                    severity="SECURITY_BLOCK",
                    surface="archive_security",
                    symbol=m,
                    message=f"Path traversal entry detected in archive: '{m}' (CWE-22).",
                    remediation="Regenerate archive with sanitized relative paths.",
                )
            )
        if _is_sensitive_member(m):
            findings.append(
                ContractFinding(
                    code="SG_SECRET_FILE_LEAK",
                    severity="SECURITY_BLOCK",
                    surface="archive_security",
                    symbol=m,
                    message=f"Sensitive or hidden config/backup file leaked in archive: '{m}' (CWE-200/552).",
                    remediation="Exclude .env, AI configs, and backup files via MANIFEST.in / gitignore.",
                )
            )

    if base_pyproject and target_pyproject:
        _audit_pyproject_delta(base_pyproject, target_pyproject, findings)

    if base_rust_source is not None and target_rust_source is not None:
        _audit_rust_abi_delta(base_rust_source, target_rust_source, findings)

    meta: dict[str, Any] = {"archive": path.name, "member_count": len(members)}
    return ContractReport(findings=tuple(findings), metadata=meta)
