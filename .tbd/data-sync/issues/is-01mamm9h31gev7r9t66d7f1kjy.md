---
type: is
id: is-01mamm9h31gev7r9t66d7f1kjy
title: "Layer 3a: Scaffold rust/ crate and implement Layer 0 protocol.rs passing 100% Tier 1 JSON vectors + proptest"
kind: task
status: open
priority: 1
version: 2
spec_path: docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md
labels: []
dependencies:
  - type: blocks
    target: is-01mamm9hd6mkz1230rp3s5x3j1
parent_id: is-01makt5hrwn885bay64h7mheqp
created_at: 2026-12-24T18:16:25.952Z
updated_at: 2026-12-24T18:16:26.277Z
---
Scaffold rust/ (Cargo.toml edition 2024, MSRV 1.85, Cargo.lock, rust-toolchain.toml, rustfmt.toml, deny.toml, clippy.toml, [lints] floor, check_rust_cross_lint.py, verify_rust_package.py) and implement rust/src/protocol.rs (#![forbid(unsafe_code)]) passing 100% conformance/vectors/*.json + proptest.
