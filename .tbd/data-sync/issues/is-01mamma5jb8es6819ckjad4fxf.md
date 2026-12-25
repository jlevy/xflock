---
type: is
id: is-01mamma5jb8es6819ckjad4fxf
title: "Decision: TypeScript Windows/macOS syscall strategy (pure Node Layer 1 first vs napi-rs)"
kind: task
status: closed
priority: 1
version: 3
spec_path: docs/project/specs/active/plan-2026-12-24-cross-language-conformance-and-ports.md
labels:
  - decision
dependencies: []
parent_id: is-01makt5gyqdj4v474s33pvxn8k
created_at: 2026-12-24T18:16:46.923Z
updated_at: 2026-12-25T15:48:42.632Z
closed_at: 2026-12-25T15:48:42.632Z
close_reason: "Decided under the owner's delegation: pure Node.js without a native add-on. The limits on Windows stay documented."
resolution: null
duplicate_of: null
---
Open Question 1 (tentative proposal under decisions: tentative grant): Proceed with Option B first (pure zero-dependency TypeScript, engines.node >= 20, behind Layer 1 FsOps seam with explicit fail-closed macOS/Windows boundaries in conformance/fs-policy-matrix.md and parity_classes.py) so TypeScript builds in parallel with Rust immediately, leaving optional napi-rs cleanly pluggable under Layer 1 later without changing public API. Awaits final user sign-off.

## Notes

Implemented as proposed on #11 and #13, without the promise of a pluggable native backend. The accepted limits on Windows are in "Design: TypeScript strategy on Windows" under xf-fffb and in typescript/README.md. Only the owner's sign-off is missing.
