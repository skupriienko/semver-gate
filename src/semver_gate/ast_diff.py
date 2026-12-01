"""AST API contract diffing across Python modules, PEP 562, __slots__, MRO, and mock.patch."""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass
from typing import Any

from .models import ContractFinding, ContractReport

_MOCK_PATCH_RE = re.compile(r"""patch\(\s*["']([A-Za-z_][A-Za-z0-9_.]*)["']""")


@dataclass(frozen=True, slots=True)
class FuncSig:
    name: str
    pos_args: tuple[str, ...]
    kwonly_args: tuple[str, ...]
    defaults: dict[str, str]
    has_vararg: bool
    has_kwarg: bool
    is_async: bool


@dataclass(frozen=True, slots=True)
class ClassSig:
    name: str
    bases: tuple[str, ...]
    has_slots: bool
    slots_has_dict: bool
    methods: dict[str, FuncSig]


@dataclass(frozen=True, slots=True)
class ModuleSurface:
    module_name: str
    functions: dict[str, FuncSig]
    classes: dict[str, ClassSig]
    has_getattr: bool
    all_exports: tuple[str, ...]


def _path_to_module(rel_path: str) -> str:
    norm = rel_path.replace("\\", "/")
    if norm.startswith("src/"):
        norm = norm[4:]
    if norm.endswith("/__init__.py"):
        norm = norm[: -len("/__init__.py")]
    elif norm.endswith(".py"):
        norm = norm[:-3]
    return norm.replace("/", ".")


def _extract_func_sig(node: ast.FunctionDef | ast.AsyncFunctionDef) -> FuncSig:
    args = node.args
    pos_names = [a.arg for a in args.posonlyargs] + [a.arg for a in args.args]
    kw_names = [a.arg for a in args.kwonlyargs]
    defaults: dict[str, str] = {}

    if args.defaults:
        offset = len(pos_names) - len(args.defaults)
        for idx, d in enumerate(args.defaults):
            defaults[pos_names[offset + idx]] = ast.unparse(d)

    for kw_name, kw_def in zip(kw_names, args.kw_defaults, strict=False):
        if kw_def is not None:
            defaults[kw_name] = ast.unparse(kw_def)

    return FuncSig(
        name=node.name,
        pos_args=tuple(pos_names),
        kwonly_args=tuple(kw_names),
        defaults=defaults,
        has_vararg=args.vararg is not None,
        has_kwarg=args.kwarg is not None,
        is_async=isinstance(node, ast.AsyncFunctionDef),
    )


def _extract_all_exports(tree: ast.Module) -> tuple[str, ...]:
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for tgt in stmt.targets:
                if isinstance(tgt, ast.Name) and tgt.id == "__all__" and isinstance(stmt.value, (ast.List, ast.Tuple)):
                    items = [
                        elt.value
                        for elt in stmt.value.elts
                        if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
                    ]
                    return tuple(items)
    return ()


def parse_module_surface(rel_path: str, source: str) -> ModuleSurface:
    """Parse a single Python module into its public AST contract surface."""
    mod_name = _path_to_module(rel_path)
    tree = ast.parse(source, filename=rel_path)
    functions: dict[str, FuncSig] = {}
    classes: dict[str, ClassSig] = {}
    has_getattr = False

    for stmt in tree.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if stmt.name == "__getattr__":
                has_getattr = True
            elif not stmt.name.startswith("_"):
                functions[stmt.name] = _extract_func_sig(stmt)
        elif isinstance(stmt, ast.ClassDef) and not stmt.name.startswith("_"):
            bases = tuple(ast.unparse(b) for b in stmt.bases)
            has_slots = False
            slots_has_dict = False
            methods: dict[str, FuncSig] = {}
            for item in stmt.body:
                if isinstance(item, ast.Assign):
                    for tgt in item.targets:
                        if isinstance(tgt, ast.Name) and tgt.id == "__slots__":
                            has_slots = True
                            if "__dict__" in ast.unparse(item.value):
                                slots_has_dict = True
                elif isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)) and (
                    item.name == "__init__" or not item.name.startswith("_")
                ):
                    methods[item.name] = _extract_func_sig(item)
            classes[stmt.name] = ClassSig(
                name=stmt.name,
                bases=bases,
                has_slots=has_slots,
                slots_has_dict=slots_has_dict,
                methods=methods,
            )

    return ModuleSurface(
        module_name=mod_name,
        functions=functions,
        classes=classes,
        has_getattr=has_getattr,
        all_exports=_extract_all_exports(tree),
    )


def _compare_func_sigs(symbol: str, base: FuncSig, target: FuncSig, findings: list[ContractFinding]) -> None:
    if base.is_async != target.is_async:
        findings.append(
            ContractFinding(
                code="SG_ASYNC_MISMATCH",
                severity="BREAKING",
                surface="ast_signature",
                symbol=symbol,
                message=f"Coroutine status changed ({base.is_async} -> {target.is_async}).",
                remediation="Preserve sync/async signature or expose a separate async_* method.",
            )
        )

    for arg in base.pos_args:
        if arg not in target.pos_args and arg not in target.kwonly_args and not target.has_kwarg:
            findings.append(
                ContractFinding(
                    code="SG_PARAM_REMOVED",
                    severity="BREAKING",
                    surface="ast_signature",
                    symbol=symbol,
                    message=f"Parameter '{arg}' was removed from '{symbol}'.",
                    remediation=f"Restore optional parameter '{arg}' with a deprecation alias.",
                )
            )

    if base.pos_args and target.pos_args and len(target.pos_args) >= len(base.pos_args):
        for i, arg in enumerate(base.pos_args):
            if i < len(target.pos_args) and target.pos_args[i] != arg and not target.has_vararg:
                findings.append(
                    ContractFinding(
                        code="SG_PARAM_REORDERED",
                        severity="BREAKING",
                        surface="ast_signature",
                        symbol=symbol,
                        message=f"Positional parameter order changed at index {i}: '{arg}' -> '{target.pos_args[i]}'.",
                        remediation="Keep positional parameter order stable; append new parameters as keyword-only.",
                    )
                )
                break

    for arg, old_def in base.defaults.items():
        if arg in target.defaults and target.defaults[arg] != old_def:
            findings.append(
                ContractFinding(
                    code="SG_DEFAULT_CHANGED",
                    severity="BEHAVIORAL_SHIFT",
                    surface="ast_signature",
                    symbol=symbol,
                    message=f"Default for '{arg}' changed from {old_def} to {target.defaults[arg]}.",
                    remediation="Preserve existing default in minor releases or document behavioral shift.",
                )
            )

    new_kw = set(target.kwonly_args) - set(base.kwonly_args)
    for nk in sorted(new_kw):
        if nk in target.defaults:
            findings.append(
                ContractFinding(
                    code="SG_SAFE_ADDITION",
                    severity="SAFE_ADDITION",
                    surface="ast_signature",
                    symbol=symbol,
                    message=f"Added backward-compatible optional keyword parameter '{nk}'.",
                )
            )
        else:
            findings.append(
                ContractFinding(
                    code="SG_REQUIRED_KW_ADDED",
                    severity="BREAKING",
                    surface="ast_signature",
                    symbol=symbol,
                    message=f"Added required keyword-only parameter '{nk}' without default.",
                    remediation=f"Provide a default value for '{nk}'.",
                )
            )


def _extract_mock_targets(consumer_files: dict[str, str]) -> set[str]:
    targets: set[str] = set()
    for src in consumer_files.values():
        for match in _MOCK_PATCH_RE.finditer(src):
            targets.add(match.group(1))
    return targets


def audit_source_pair(
    base_files: dict[str, str],
    target_files: dict[str, str],
    *,
    consumer_files: dict[str, str] | None = None,
) -> ContractReport:
    """Compare baseline and target Python source maps across AST, PEP 562, __slots__, MRO, and mocks."""
    base_mods = {
        _path_to_module(p): parse_module_surface(p, s)
        for p, s in base_files.items()
        if p.endswith(".py")
    }
    target_mods = {
        _path_to_module(p): parse_module_surface(p, s)
        for p, s in target_files.items()
        if p.endswith(".py")
    }

    findings: list[ContractFinding] = []

    for mod_name, b_mod in sorted(base_mods.items()):
        t_mod = target_mods.get(mod_name)
        if t_mod is None:
            findings.append(
                ContractFinding(
                    code="SG_MODULE_REMOVED",
                    severity="BREAKING",
                    surface="module_layout",
                    symbol=mod_name,
                    message=f"Public module '{mod_name}' was removed.",
                    remediation="Restore module or provide a PEP 562 lazy re-export shim.",
                )
            )
            continue

        if b_mod.has_getattr and not t_mod.has_getattr:
            findings.append(
                ContractFinding(
                    code="SG_PEP562_MISSING",
                    severity="BREAKING",
                    surface="pep562",
                    symbol=mod_name,
                    message=f"Module '{mod_name}' removed PEP 562 '__getattr__' lazy dispatch.",
                    remediation="Keep allowlisted _LAZY_SUBMODULES in __getattr__.",
                )
            )

        for fn_name, b_fn in sorted(b_mod.functions.items()):
            t_fn = t_mod.functions.get(fn_name)
            if t_fn is None:
                findings.append(
                    ContractFinding(
                        code="SG_SYMBOL_REMOVED",
                        severity="BREAKING",
                        surface="ast_signature",
                        symbol=f"{mod_name}.{fn_name}",
                        message=f"Function '{mod_name}.{fn_name}' was removed.",
                    )
                )
            else:
                _compare_func_sigs(f"{mod_name}.{fn_name}", b_fn, t_fn, findings)

        for cls_name, b_cls in sorted(b_mod.classes.items()):
            t_cls = t_mod.classes.get(cls_name)
            if t_cls is None:
                findings.append(
                    ContractFinding(
                        code="SG_CLASS_REMOVED",
                        severity="BREAKING",
                        surface="ast_signature",
                        symbol=f"{mod_name}.{cls_name}",
                        message=f"Class '{mod_name}.{cls_name}' was removed.",
                    )
                )
                continue

            if not b_cls.has_slots and t_cls.has_slots and not t_cls.slots_has_dict:
                findings.append(
                    ContractFinding(
                        code="SG_SLOTS_NO_DICT",
                        severity="TEST_MOCK_BREAK",
                        surface="slots_mocking",
                        symbol=f"{mod_name}.{cls_name}",
                        message=f"Class '{cls_name}' added __slots__ without '__dict__', breaking instance monkeypatching.",
                        remediation="Include '__dict__' in __slots__ or keep class-level patch support.",
                    )
                )

            if b_cls.bases and t_cls.bases != b_cls.bases and ("Error" in cls_name or "Exception" in cls_name):
                findings.append(
                    ContractFinding(
                        code="SG_MRO_NARROWED",
                        severity="BREAKING",
                        surface="exception_mro",
                        symbol=f"{mod_name}.{cls_name}",
                        message=f"Exception MRO bases changed for '{cls_name}': {b_cls.bases} -> {t_cls.bases}.",
                        remediation="Preserve original base exception class in MRO.",
                    )
                )

            for m_name, b_m in sorted(b_cls.methods.items()):
                t_m = t_cls.methods.get(m_name)
                if t_m is None:
                    findings.append(
                        ContractFinding(
                            code="SG_METHOD_REMOVED",
                            severity="BREAKING",
                            surface="ast_signature",
                            symbol=f"{mod_name}.{cls_name}.{m_name}",
                            message=f"Method '{cls_name}.{m_name}' was removed.",
                        )
                    )
                else:
                    _compare_func_sigs(f"{mod_name}.{cls_name}.{m_name}", b_m, t_m, findings)

    if consumer_files:
        for patch_target in sorted(_extract_mock_targets(consumer_files)):
            parts = patch_target.split(".")
            if len(parts) >= 2:
                mod_key = ".".join(parts[:-1])
                sym = parts[-1]
                t_mod = target_mods.get(mod_key)
                if t_mod is None or (sym not in t_mod.functions and sym not in t_mod.classes):
                    findings.append(
                        ContractFinding(
                            code="SG_MOCK_PATCH_BROKEN",
                            severity="TEST_MOCK_BREAK",
                            surface="mock_patch",
                            symbol=patch_target,
                            message=f"Consumer mock.patch target '{patch_target}' no longer resolves in target module.",
                            remediation=f"Re-export '{sym}' in '{mod_key}'.",
                        )
                    )

    meta: dict[str, Any] = {
        "base_modules": len(base_mods),
        "target_modules": len(target_mods),
        "consumer_files": len(consumer_files or {}),
    }
    return ContractReport(findings=tuple(findings), metadata=meta)
