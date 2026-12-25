# Supply-Chain Security

This repository delays new executable dependencies across every language ecosystem for
at least 14 days, installs from committed lockfiles, disables package-manager lifecycle
scripts where supported, and pins GitHub Actions to full reviewed commit SHAs.

## Ecosystem Controls

| Ecosystem | Directory | Cool-Off Control | Lockfile and CI Rule |
| --- | --- | --- | --- |
| Python (`uv`) | `python/` | `exclude-newer = "14 days"` in [python/uv.toml](python/uv.toml) | Commit `python/uv.lock`; run `uv lock --check` and `--locked` in CI; build wheels/sdists offline with `--no-build-isolation` from the locked `build` group |
| Rust (`cargo`) | `rust/` | Manual 14-day review before updating (Cargo has no cool-off setting) | Commit `rust/Cargo.lock`; run `--locked` in CI; pin the toolchain in [rust/rust-toolchain.toml](rust/rust-toolchain.toml); check advisories, licenses, and sources against [rust/deny.toml](rust/deny.toml) with a pinned `cargo-deny` |
| TypeScript (`pnpm`) | `typescript/` | `minimumReleaseAge: 20160` (minutes) in [typescript/pnpm-workspace.yaml](typescript/pnpm-workspace.yaml) | Commit `typescript/pnpm-lock.yaml`; install with `--frozen-lockfile`; `ignoreScripts: true` and `blockExoticSubdeps: true`; run `pnpm audit` in CI; never use `npx`/`pnpm dlx` in CI |
| GitHub Actions | `.github/workflows/` | Manual 14-day review before updating pins | Pin every `uses:` to a full 40-char commit SHA; verify `setup-uv` SHA-256 checksums with `require-checksums: true`; read-only top-level permissions; `persist-credentials: false` |

A pull request that changes a pin without an automatic cool-off (a crate, the Rust
toolchain, an action, or a tool that an action installs) states the date of the upstream
release and where it was read.

## Runtime Dependency Policy

Every shipped `xflock` library implementation aims for **zero third-party runtime
dependencies** (Python stdlib only; Rust stdlib plus minimal audited OS bindings `libc`
and `windows-sys`; TypeScript Node built-ins only).
Adding any runtime or development dependency requires:

1. Confirming the dependency is necessary and verifying its canonical repository and
   spelling.
2. Selecting a release published at least 14 full days ago.
3. Updating only the relevant lockfile and reviewing the manifest and lockfile diffs.
4. Running `make check` and the relevant ecosystem audit before committing.

For any approved, time-bounded fresh-release exception (such as a CVE fix), use a
package-scoped entry (`exclude-newer-package = { package = "YYYY-MM-DDTHH:MM:SSZ" }` in
`python/uv.toml`) and remove it once the release clears the 14-day window.
Agents never self-approve exceptions.

The governing policy is `tbd guidelines supply-chain-hardening` and the
[Supply Chain Hardening guidebook](https://github.com/jlevy/supply-chain-hardening).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
