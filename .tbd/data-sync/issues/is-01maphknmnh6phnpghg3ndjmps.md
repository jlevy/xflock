---
type: is
id: is-01maphknmnh6phnpghg3ndjmps
title: "Design: VERSION and the release verifier"
kind: task
status: closed
priority: 2
version: 2
labels: []
dependencies: []
parent_id: is-01maphkk2e0xhw7sz2mxc7n3xj
review: null
created_at: 2026-12-25T12:08:01.429Z
updated_at: 2026-12-27T16:39:28.958Z
closed_at: 2026-12-27T16:39:28.958Z
close_reason: "Historical design reference notes for PRs #8–#13, all merged to main (xf-jg9u). Remaining owner launch step (release environment and Trusted Publishers) is tracked in xf-gk07."
resolution: null
duplicate_of: null
---
## 9. `VERSION` and the release verifier

Findings: #13 B9, B10, B11, B12, B18, B19, #13 A6, #11 B26 item 2, bead xf-x4ze. Owner #13, except the TypeScript export (#11). The verifier and `VERSION` exist only in #13, so nothing here ripples below #11.

### What drives what

```
VERSION  (the only version edited by hand)
   |  devtools/set_version.py [NEW_VERSION]        writes
   +--> typescript/package.json        "version"
   +--> rust/Cargo.toml                [package] version
   +--> rust/Cargo.lock                the [[package]] entry named "xflock"
   |
   |  devtools/verify_release_plan.py (make check, CI, release)   checks
   +--> the three copies above
   +--> CHANGELOG.md has a non-empty section "## [<VERSION>]"   (written by hand)
   +--> at release: tag == v<VERSION>, tag commit on main, artifact names, metadata and hashes
Python: no copy. The version comes from the Git tag (uv-dynamic-versioning) and
        xflock.__version__ reads the installed metadata. Rust exports no version constant.
```

A version bump is two hand edits (`python devtools/set_version.py X.Y.Z`, then the changelog section) instead of eight. Decision on xf-x4ze: keep one root `VERSION` shared by the three packages, as the bead proposes, with this writer. #12 B16 lands below it in the stack, as Review B asked.

### `devtools/set_version.py` (new, standard library only, about 70 lines)

- `set_version.py` rewrites the three copies from `VERSION`. `set_version.py X.Y.Z` first writes `VERSION` (one line, trailing newline). It prints each file it changed and reminds that `CHANGELOG.md` needs `## [X.Y.Z]`. One option, `--repo-root`, as in the verifier.
- Accepted versions: `MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH-(alpha|beta|rc).N`, the grammar of B12 below.
- Each copy is changed by one anchored text replacement that must match exactly once, so formatting is untouched: `^  "version": "[^"]*",$` in `package.json`; the first `^version = "[^"]*"$` after `^\[package\]$` and before the next line that starts with `[` in `Cargo.toml`; `[[package]]\nname = "xflock"\nversion = "[^"]*"` in `Cargo.lock`. After writing, the script parses the three files (`json`, `tomllib`) and fails if any value differs from the new version.
- No `--check` mode: the verifier is the one checker.
- Tests (`python/tests/test_verify_release_plan.py`, with the existing synthetic-repository helper): after `set_version.main(["9.8.7", "--repo-root", tmp])` the verifier passes; before it, the verifier names each stale file, one at a time, including `rust/Cargo.lock`; a file in which the pattern matches zero or two times makes the script fail without writing anything.

### Removed

| Removed | Where | Why |
| --- | --- | --- |
| `export const VERSION = "0.1.0"` | `typescript/src/index.ts:28` (#11), with its import and assertion in `tests/xflock.test.ts` (`:27`, `:1133`) and the name in `typescript/README.md:82` | The one copy no tool derives. Rust has no such export, and adding one later is not a breaking change while removing one is. `tests/conformance_driver.mjs:179` reports the `version` field of the `package.json` one directory above the artifact's directory instead (`meta.version` is only printed) |
| `_TS_VERSION_CONST_RE` and the `index.ts` branch of `verify_typescript_package` | `verify_release_plan.py:80`, `:343-357`; the `ts_index_version` test parameter | Follows from the line above. #13 must make this change when it is rebased on #11 |
| `--require-rust`, `--require-channels`, the parameters `require_rust` and `require_channels`, `EMPTY_CHANNELS`, `_parse_channels_arg` | `verify_release_plan.py`; call sites `Makefile:52`, `ci.yml:517`, `release.yml:311-312`, `:331-332`, `:341`, `:621-622`, `docs/publishing.md:30`, `:35`, `:42`, `:124`; the string pinned at `test_docs_and_workflows.py:312` | #13 B18. Every call site passes them. Rust is always required; with `--artifacts-dir`, all of `pypi`, `npm`, `crates.io` are always required. Synthetic test repositories get a `rust/Cargo.toml` |
| Prerelease labels `a`, `b`, `c`, `pre`, `preview`, `dev` and the optional number | `_PEP440_PRERELEASE_RE`, `_PEP440_LABEL_MAP` (`:65-78`) | #13 B12, below |
| The literal `0.1.0` in the live-repository test | `test_live_repository_release_plan_and_changelog_conventions` in `test_verify_release_plan.py` | It reads `VERSION` instead |

Kept, as #13 A6 asks: exact archive metadata checks, tag and commit binding, the manifest and its hashes, the isolated consumers, channel-scoped publication evidence, and the changelog check in `make check`.

### Verifier changes now

- **Lockfile (B19).** New check: the entry of `rust/Cargo.lock` named `xflock` that has no `source` has the version in `VERSION`; reported as target `rust/Cargo.lock`.
- **B9.** The default of `--main-ref` and of the `main_ref` parameters (`:291`, `:1188`, `:1336`) is `refs/remotes/origin/main`. A `--main-ref` that does not start with `refs/` is rejected, so the ambiguity cannot come back through the flag. `release.yml:94` already fetches into that ref. Test: the repro from the finding (`git tag origin/main HEAD` in a clone whose `HEAD` is not merged) still fails.
- **B10.** Full mode: `--expect-commit X` requires the resolved `--commit` to be `X`, with or without a manifest; with `--verify-manifest`, the manifest's `source_commit` must equal the resolved commit. `--manifest-only` rejects `--check-main-ancestry`, `--commit`, `--main-ref`, `--write-manifest` and `--repo-root`; `--main-ref` without `--check-main-ancestry` is rejected. To see whether a flag was given, the parser defaults of `--commit`, `--main-ref` and `--repo-root` become `None` and the real defaults are applied in `main`. Tests: both repros from the finding fail; each rejected combination exits 1 with a message that names the flag.
- **B12.** A version is `MAJOR.MINOR.PATCH` or `MAJOR.MINOR.PATCH-(alpha|beta|rc).N`, with `N` matching `0|[1-9][0-9]*`. `read_version_file` rejects anything else, so `make check` fails at once. The mapping to PEP 440 (`aN`, `bN`, `rcN`) is then one-to-one and keeps the order on all three registries. Tests: `0.1.0-rc1`, `-c.1`, `-pre.1`, `-preview.1`, `-dev.1`, `-rc` are rejected; `-alpha.1 < -beta.1 < -rc.1 <` the release, in both orderings.
- **B11.** One helper used by the four `_inspect_*` functions:
  - Every member name is relative, has no `..`, empty or `.` component, no backslash, no drive and no NUL. Tar members are regular files or directories only (no symbolic or hard links, devices, FIFOs); a zip entry whose Unix mode is a symbolic link is rejected.
  - Wheel: the file name is exactly `xflock-<pep440>-py3-none-any.whl`; members match `xflock/<name>.py`, `xflock/py.typed`, or `xflock-<pep440>.dist-info/` followed by `METADATA`, `WHEEL`, `RECORD` or `licenses/LICENSE`.
  - sdist: one root `xflock-<pep440>/`; below it `PKG-INFO`, `README.md`, `LICENSE`, `pyproject.toml`, `.gitignore`, `src/xflock/<name>.py`, `src/xflock/py.typed`, `tests/<name>.py`.
  - npm: exactly `package/package.json`, `package/README.md`, `package/LICENSE`, `package/dist/index.mjs`, `package/dist/index.d.mts`.
  - crate: one root `xflock-<version>/`; below it `.cargo_vcs_info.json`, `Cargo.toml`, `Cargo.toml.orig`, `Cargo.lock`, `README.md`, `LICENSE`, `src/**/*.rs`, `tests/*.rs`, `examples/*.rs`. No `build.rs`.
  - These lists are the members of the four artifacts as built today (read from a wheel, sdist, tarball and crate that an earlier reproducibility check built from this stack: 10, 13, 5 and 14 members). A new kind of file needs an edit to the list, which is the point.
  - Tests: each synthetic artifact from the finding is rejected (a `.pth` file, an extra top-level package, `../`, an absolute member, a symbolic link, a second top-level directory, an added `build.rs`, the wheel named `xflock-0.1.0-1evil-cp27-cp27mu-win32.whl`).

### Deferred

Moving the `_inspect_*` checks into the three package verifiers and shrinking this file (second half of #13 B19, an estimated 400 to 500 lines): post-merge. It is a pure refactor of release tooling that has never run for real, and the first rehearsal should run against code that is not moving. When it is done, the B11 helper moves with it.

### Risks

- Removing the TypeScript `VERSION` export is an API decision; it is listed under "Open for the user" with the alternative (keep the export and add `typescript/src/index.ts` as a fourth copy that `set_version.py` writes and the verifier checks).
- The B11 lists are strict. A build tool upgrade that adds a metadata file fails the release rehearsal, not a publish: the lists are checked in `build-and-verify`, before any upload.
