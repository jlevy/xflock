# `xflock` (Rust)—Planned Port

This directory will hold the wire-compatible Rust implementation of `xflock`.

## Design and Implementation References

- **Normative wire specification:** [docs/xflock-spec.md](../docs/xflock-spec.md)
  (`xflock/v1.0` Wire and Interoperability Specification)
- **Rust syscall and platform notes:**
  [Implementing `xflock/v1.0` in Rust](../docs/xflock-notes.md#implementing-xflockv10-in-rust)
  (covering Win32 `MoveFileExW(..., 0)`, direct `libc::fsync` on macOS, explicit
  `close(2)` error checks on Unix NFS, and `\\?\` long-path handling)
- **Design rationale and boundaries:** [docs/xflock-reference.md](../docs/xflock-reference.md)
- **Repository layout and roadmap:** [docs/development.md](../docs/development.md#repository-layout)
- **Tracking bead:** `xf-t1q8` (plus cross-language interoperability suite `xf-obj2`)

## Target Quality Floor

When scaffolding `rust/`, follow `tbd guidelines rust-project-setup`,
`rust-lint-format-rules`, and `supply-chain-hardening` (modeled on `fdu`):

- Single library crate (`rust/Cargo.toml`, `edition = "2024"`, pinned `rust-toolchain.toml`,
  explicit MSRV `rust-version = "1.85"`, `rustfmt.toml`, `deny.toml`).
- Minimal OS bindings only (`libc` on Unix, narrow `windows-sys` features on Windows).
- `[lints.rust]`: `warnings = "deny"`, `missing_docs = "deny"`, `unsafe_code = "deny"`
  (with narrow, audited `#[allow(unsafe_code)]` only at syscall boundaries).
- `[lints.clippy]`: `pedantic = { level = "deny", priority = -1 }`, `unwrap_used = "deny"`.
- Wired into root `Makefile` (`rust-check`, `rust-lint`, `rust-test`, `rust-audit`) and
  `.github/workflows/ci.yml`.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
