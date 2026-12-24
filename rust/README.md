# `xflock` (Rust) — Planned Port

This directory will hold the wire-compatible Rust implementation of `xflock`.

## Design and Implementation References

- **Normative wire specification:** [docs/mkdir-lock-reference.md](../docs/mkdir-lock-reference.md)
  (Part 2: Normative Wire and Interoperability Contract)
- **Rust syscall and platform notes:** [Appendix: Implementing in Rust](../docs/mkdir-lock-reference.md#appendix-implementing-mkdir_lockv10-in-rust)
  (covering Win32 `MoveFileExW(..., 0)`, direct `libc::fsync` on macOS, explicit
  `close(2)` error checks on Unix NFS, and `\\?\` long-path handling)
- **Repository architecture:** [docs/architecture.md](../docs/architecture.md)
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
