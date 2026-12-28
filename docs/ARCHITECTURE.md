# semver-gate — Architecture

`semver-gate` audits Python AST shifts, PEP 562 lazy-import gaps, `__slots__` mock breaks, exception MRO narrowings, in-memory wheel/sdist security, PEP 561 markers, and Rust C-ABI exports before PyPI publication.

## System Topology

```text
Base vs Target (Python / Rust / .whl / .tar.gz)
  -> AST & Runtime Parity Auditor (src/semver_gate/ast_diff.py)
  -> In-Memory Archive & ABI Auditor (src/semver_gate/wheel_abi.py)
  -> Pure-Safe Rust Scanner (semver-gate-rs, #![forbid(unsafe_code)], shell=False, timeout=5.0)
  -> 7-Law Release FSM (LAW_01..LAW_07) + SHA-256 Receipt Knot
  -> Classic TDD Pytest Witness Emitter + 8-Tool Stdio MCP Server (<= 8,000 chars)
```

## Key Design Decisions

1. **Zero-Dependency Core + Pure-Safe Rust:** Python stdlib handles AST and in-memory `zipfile`/`tarfile` auditing; `semver-gate-rs` accelerates scanning with `#![forbid(unsafe_code)]` and a 1:1 pure-Python fallback.
2. **In-Memory Archive Inspection:** Prevents zip-slip (`CWE-22`) extraction risks while scanning `.whl`/`.tar.gz` archives for leaked `.env`/`.bak`/key files (`CWE-200`).
3. **Bounded Stdio MCP Server:** Exposes 8 JSON-RPC 2.0 tools capped at `<= 8,000` characters to fit agent hook budgets.

## Failure Modes & Mitigations (FMEA)

| Failure Mode | Impact | Mitigation |
| :--- | :--- | :--- |
| Breaking signature shipped in minor bump | Downstream `TypeError` | `SG_PARAM_REMOVED` / `LAW_01..LAW_07` FSM block |
| Zip-slip `../` in wheel/sdist | Arbitrary file write (`CWE-22`) | Strict in-memory `zipfile`/`tarfile` audit (`SG_ZIP_SLIP`) |
| Secret/backup file leaked in wheel | Credential exposure (`CWE-200`) | `SG_SECRET_FILE_LEAK` check prior to publish |
| Rust binary missing or slow | Hanging CI step | `shell=False`, `timeout=5.0`, pure-Python fallback |

See also: [spec.md](spec.md), [ARCHITECTURE_AND_RATIONALE.md](ARCHITECTURE_AND_RATIONALE.md), and [COMPETITIVE_RESEARCH.md](COMPETITIVE_RESEARCH.md).

# Architecture: semver-gate

This document defines the dual-plane architecture, data flow, parity contract, operational invariants, and AIAG-VDA Failure Mode and Effects Analysis (FMEA) for `semver-gate`.

## 1. System Overview

`semver-gate` separates deterministic control-plane orchestration (zero-runtime-dependency Python `>=3.10`) from optional hot-path data-plane execution (Pure Safe Rust `#![forbid(unsafe_code)]` with exact pure-Python fallback).

## 2. End-to-End Pipeline

```text
  Caller (CLI / Python API / Stdio MCP)
                 |
                 v
  [Stage 1] Input Validation & Canonical Normalization
                 |     - Strict type/schema validation
                 |     - Control-byte & path-traversal guards
                 v
  [Stage 2] Deterministic Core Engine
                 |---> Optional Pure Safe Rust Worker (#![forbid(unsafe_code)])
                 |---> Pure-Python Reference Fallback (1:1 parity)
                 v
  [Stage 3] Structured Output & Verification Receipt
                 |     - Deterministic JSON ordering
                 |     - Reproducible exit codes (0 pass / non-zero fail)
                 v
  Downstream CI/CD Gate, Agent Harness, or Operator
```

## 3. Dual-Plane Parity Contract

1. **Zero mandatory runtime dependencies:** `pyproject.toml` keeps `dependencies = []` on the Python control plane.
2. **Bit-for-bit fallback parity:** Whenever a Rust worker binary is absent or disabled, the pure-Python fallback returns semantically identical results for shared golden fixtures.
3. **Fail-closed safety:** Invalid inputs, malformed payloads, or out-of-range parameters raise explicit typed errors or return non-zero exit codes rather than silently degrading.

## 4. Verification Pyramid

| Tier | Scope | Guarantee |
| :--- | :--- | :--- |
| Unit | Core functions, parsers, validators | Deterministic edge-case correctness |
| Integration | CLI, API, MCP, and fallback paths | End-to-end contract parity |
| Property | Randomized valid/invalid inputs | Idempotence & invariant preservation |
| Security / Fuzz | Malformed / hostile inputs | Zero unhandled crashes or injections |
| Documentation | `README.md` + `docs/*.md` | Reader-first accuracy & zero drift |

## 5. AIAG-VDA Failure Mode & Effects Analysis (FMEA)

| Failure Mode | Potential Effect | Root Cause | Severity | Mitigation | Verification |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Malformed input payload | Incorrect verdict or crash | Missing boundary check | High | Strict schema & type validation | Unit + fuzz tests |
| Rust/Python plane drift | Divergent outputs | Unsynced edit in one plane | High | Shared golden-fixture parity tests | CI parity gate |
| Worker binary missing | Slightly higher latency | Release crate not built | Low | Automatic pure-Python fallback | Fallback test |
| Unbounded input size | Memory/CPU exhaustion | No ceiling on input | High | Explicit size limits & timeouts | Stress/edge test |
| Non-deterministic ordering | Flaky CI receipts | Unsorted dicts/sets | Medium | Canonical sorted-key serialization | Property test |
| Doc/API drift | Operator misuse | Undocumented flag change | Medium | Automated doc quality audit | `audit_doc_quality.py` |

## 6. Operational Constraints

- Local-first, offline-safe execution with no mandatory external SaaS calls.
- Explicit exit codes and JSON output modes for CI/CD integration.
- No `unsafe` Rust blocks and no hidden global mutable state.

## 7. Related Documentation

- [README](../README.md)
- [Competitive Research](COMPETITIVE_RESEARCH.md)
