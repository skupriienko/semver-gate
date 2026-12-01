---
name: semver-gate
description: Audit Python AST API contracts, PEP 562 lazy loaders, __slots__ mock parity, .whl/.tar.gz security, PEP 561 py.typed markers, and Rust C-ABI exports before release.
version: 1.0.0
license: MIT
---

# semver-gate Skill

Run `semver-gate` before tagging any minor or patch Python or hybrid Rust release.

## Commands

1. Compare two source trees for breaking AST, PEP 562, `__slots__`, and MRO changes:
   ```bash
   semver-gate diff ./base_src ./target_src --json
   ```
2. Check a built `.whl` or `.tar.gz` archive in memory without disk extraction:
   ```bash
   semver-gate wheel ./dist/pkg-1.0.0-py3-none-any.whl --json
   ```
3. Emit failing `pytest` Red-witness tests for every blocking contract break:
   ```bash
   semver-gate witness ./base_src ./target_src
   ```
4. Check a Python or Rust source file with `semver-gate-rs`:
   ```bash
   semver-gate abi ./rust/src/lib.rs
   ```

## Rules

- Reject any `minor` or `patch` release that fails `LAW_01..LAW_07` in `evaluate_release_fsm()`.
- Write a failing Red-witness test before adding compatibility shims.
- Never extract untrusted wheels or sdists to disk before running `audit_wheel_or_sdist()`.
