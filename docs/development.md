# Development

`xflock` is a multi-language repository housing independent, wire-compatible
implementations of one normative on-disk locking protocol in **Python**, **Rust**, and
**TypeScript**, verified together by a shared language-neutral conformance suite.

## Repository Layout

```text
xflock/
├── VERSION                  # Single version authority shared across all 3 packages
├── CHANGELOG.md             # Release notes extracted for GitHub Releases
├── conformance/             # Language-neutral Tiers 1-3 conformance and interop suite
│   ├── vectors/             # Declarative Layer 0 JSON vectors (generated from Python)
│   ├── vector-goldens.json  # Expected answers worked out by hand from the specification
│   ├── scenarios/           # Black-box protocol scenario definitions
│   ├── faults/catalog.json  # Normative commit-boundary fault catalog
│   ├── test-mapping/        # Which scenarios or port tests cover each Python test
│   ├── fs-policy-matrix.md  # Layer 1 and Layer 2 OS syscall policy matrix
│   ├── run_conformance.py   # Tier 2 packaged-artifact scenario and parity runner
│   ├── run_packaged_suite.py # Build packaged drivers once for parity, interop, and broken-lock
│   ├── parity_classes.py    # Mechanical cross-language deviation classifier
│   ├── interop.py           # Live pairwise and 3-way cross-language interop oracle
│   ├── diff_fuzz.py         # Seeded 3-way Layer 0 differential fuzzer
│   ├── cli/                 # Black-box CLI conformance suite (run_cli_conformance.py)
│   └── tests/               # Tests of the harness itself
├── python/                  # Python package (simple-modern-uv: uv, ruff, basedpyright, pytest)
│   ├── pyproject.toml
│   ├── uv.toml              # Single source of truth for uv required-version and 14-day cool-off
│   ├── uv.lock
│   ├── README.md            # Self-contained PyPI package README
│   ├── LICENSE
│   ├── src/xflock/          # 4-layer core DAG (_protocol -> _fs -> _liveness -> locking) + CLI (_cli, __main__)
│   └── tests/
├── rust/                    # Rust crate (Edition 2024, MSRV 1.85, libc / windows-sys only)
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── rust-toolchain.toml
│   ├── rustfmt.toml
│   ├── deny.toml
│   ├── clippy.toml
│   ├── README.md            # Self-contained crates.io README
│   ├── LICENSE
│   ├── src/                 # 4-layer DAG: protocol.rs -> fs.rs -> liveness.rs -> locking.rs
│   ├── tests/
│   └── examples/            # Packaged-crate conformance driver
├── typescript/              # TypeScript package (Node >=20, pnpm, zero runtime dependencies)
│   ├── package.json
│   ├── pnpm-workspace.yaml  # 14-day minimumReleaseAge, ignoreScripts, blockExoticSubdeps
│   ├── pnpm-lock.yaml
│   ├── tsconfig.json
│   ├── eslint.config.mjs
│   ├── tsdown.config.mjs
│   ├── vitest.config.ts
│   ├── README.md            # Self-contained npm package README
│   ├── LICENSE
│   ├── src/                 # 4-layer DAG: protocol.ts -> fs.ts -> liveness.ts -> locking.ts
│   ├── tests/
│   └── scripts/
├── docs/                    # Normative spec, CLI reference, design docs, implementation notes, QA guides
│   ├── xflock-cli.md
│   ├── xflock-reference.md
│   ├── xflock-design.md
│   ├── xflock-spec.md
│   ├── xflock-notes.md
│   ├── network-fs-qa.md
│   ├── development.md
│   ├── publishing.md
│   └── project/specs/done/
├── devtools/                # Shared lint, coverage/mapping checks, package/release/netfs verifiers
│   ├── lint.py
│   ├── set_version.py
│   ├── generate_vectors.py
│   ├── check_spec_coverage.py
│   ├── check_test_mapping.py
│   ├── check_rust_cross_lint.py
│   ├── verify_package.py
│   ├── verify_rust_package.py
│   ├── verify_ts_package.py
│   ├── verify_release_plan.py
│   ├── verify_network_fs.py
│   └── netfs/
├── .github/workflows/       # ci.yml, verify-network-fs.yml, release.yml
├── Makefile                 # Unified local quality entry point across all languages
├── SUPPLY-CHAIN-SECURITY.md
├── AGENTS.md
└── README.md
```

### Why Symmetric Language Subdirectories

Unlike a single-engine binding repository (where Python wraps a Rust core via PyO3),
`xflock` ships **independent native implementations** with zero third-party runtime
dependencies in Python and TypeScript and OS-binding-only dependencies (`libc`,
`windows-sys`) in Rust:

- **No manifest collisions:** `python/pyproject.toml`, `rust/Cargo.toml`, and
  `typescript/package.json` each own their ecosystem lockfile, cool-off policy, and
  packaged distribution metadata cleanly without escaping `..`.
- **One normative wire contract:** [xflock-spec.md](xflock-spec.md) is the single
  language-neutral specification. Python and Rust verify full `xflock` conformance
  across Linux, macOS, Windows, NFS, and SMB; pure-Node TypeScript verifies full
  `xflock` conformance and 3-way interop on Linux, macOS, NFS, and SMB and
  documents its limits on Windows (see
  [conformance/fs-policy-matrix.md](../conformance/fs-policy-matrix.md) and
  [typescript/README.md](../typescript/README.md#platform-and-implementation-notes)).
- **One unified local gate:** Root `Makefile` exposes `make check`, `make lint`,
  `make lint-check`, `make test`, `make conformance`, `make diff-fuzz`, `make build`,
  and `make verify-package`, delegating to `python-*`, `rust-*`, and `ts-*` targets.

## Tooling Prerequisites

- **Python (`python/`):** [uv](https://docs.astral.sh/uv/) (`>=0.13.10,<0.14`, matching
  `python/uv.toml`) and Python 3.11 or newer.
- **Rust (`rust/`):** Rust toolchain matching `rust/rust-toolchain.toml` (MSRV `1.85`,
  Edition 2024) and `cargo-deny` for verify-only lint checks.
  `make rust-coverage` also needs `cargo-llvm-cov` 0.9.4 and the `llvm-tools-preview`
  component of the toolchain.
- **TypeScript (`typescript/`):** Node.js 20 or newer and `pnpm`.

## Unified Developer Workflows

The root `Makefile` provides one quality entry point in both fix and verify-only modes
across Python, Rust, TypeScript, and the shared conformance suite.
(GitHub Actions call each toolchain directly rather than going through `make`.)

```shell
# Select only the checked-in python/uv.toml so ambient user configuration cannot alter
# dependency resolution or make python/uv.lock nonportable. The Makefile sets this itself.
export UV_CONFIG_FILE="$PWD/python/uv.toml"

# Install Python and TypeScript environments:
make install

# Locked install matching CI (fails if lockfiles are stale and never rewrites them):
make install-locked

# Run install, fix-mode lint, and all unit/integration tests:
make

# Auto-fix formatting and lint issues across Python, Rust, and TypeScript:
make lint

# Verify-only lint matching CI (does not modify files or lockfiles):
make lint-check

# Run Python, Rust, and TypeScript test suites against locked lockfiles:
make test

# Full verify-only handoff gate matching CI: lockfile checks, lint-check, tests,
# vector provenance check, spec XF-* coverage, test mapping, release-plan verification,
# 3-way Layer 0 diff-fuzz, and conformance meta-tests:
make check

# Run full Tier 2 packaged-artifact 3-way scenario parity, live interop, and broken-lock probe:
make conformance

# Run seeded 3-way Layer 0 differential fuzzer across Python, Rust, and TypeScript:
make diff-fuzz

# Build Python wheel/sdist, Rust release crate, and TypeScript ESM bundle:
make build

# Build and verify all three packaged artifacts in isolated offline environments:
make verify-package

# Upgrade Python dependencies within the 14-day cool-off window:
make upgrade

# Remove build and cache artifacts across all languages:
make clean
```

### Language-Scoped Targets

Run a single ecosystem directly when iterating:

- **Python:** `make python-install`, `make python-install-locked`, `make python-lint`,
  `make python-lint-check`, `make python-test`, `make python-check`,
  `make python-upgrade`, `make python-build`, `make python-verify-package`
- **Rust:** `make rust-lint`, `make rust-lint-check`, `make rust-cross-lint`,
  `make rust-test`, `make rust-coverage` (line coverage with a 90% floor; CI runs it,
  and `make rust-check` does not, because it needs one more tool), `make rust-check`,
  `make rust-build`, `make rust-verify-package`
- **TypeScript:** `make ts-install`, `make ts-install-locked`, `make ts-lint`,
  `make ts-lint-check`, `make ts-test`, `make ts-check`, `make ts-build`,
  `make ts-verify-package`
- **Conformance and release checks:** `make generate-vectors-check`,
  `make check-spec-coverage`, `make check-test-mapping`, `make verify-release-plan`,
  `make conformance`, `make diff-fuzz`

To run one targeted test directly:

```shell
UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked pytest python/tests/test_xflock.py -k basic
XFLOCK_CONFORMANCE_DIR="$PWD/conformance" cargo test --manifest-path rust/Cargo.toml --locked
pnpm --dir typescript run test
```

## Stability Without Overengineering

Two goals pull against each other here.
A lock must handle every corner case that can really happen, which takes many rounds of
fixes. And the code must stay small enough that one person can understand and maintain it,
in three languages.
So work alternates between two kinds of rounds, and neither replaces the other.

**Question the requirement before handling the corner case:** Complexity that is
inherent to the problem is acceptable: crashes, file servers, and three languages on many
systems bring enough of it.
Complexity that comes from a decision in the specification is not: fix the specification.
A loosely defined requirement creates work without end: every input that nobody ruled out
becomes a corner case with rules, tests, and reviews of its own, in three languages.
So before a fix, ask:

1. Which requirement makes this case possible, and does the goal of xflock need it?
2. If not, can xflock refuse the input, option, or mode?
   Then tighten the requirement in the specification, and delete the code and the tests
   that only served the looser one.

Lock names are the example.
They could once be almost any text, which led to rules for Unicode, reserved characters,
aliases, and lengths. A small set of ASCII characters is enough.
Follow `tbd guidelines backward-compatibility-rules` and check the `decisions` policy
grant (`tbd policy show`; `decisions: tentative` in this repo) before cutting scope.
Since v0.1.0 is released, refusing an input, option, or mode that a published release
accepted is a breaking SemVer change requiring an explicit owner decision and a breaking
version bump.

**Support only common and reliable file systems:** xflock supports a file system only if
both are true: many people really use it for shared work, and it is reliable under heavy
concurrent use in the first place, without any lock.
Every other one is explicitly not supported, and the documentation says so.
xflock has no code, options, or tests to make an unreliable or rare file system work.
A stable release comes before a wide one: a file system that passes this rule but
still needs much work is excluded until verified and listed as planned.
Support that already works stays, unless a serious problem is shown.

**Read the source code first:** Go to it early and without hesitation: the server, the
kernel, the language runtime, the library, in the version that failed.
It is the first step for a failure that is not obvious, not the last resort after
documentation, guesses, and more test runs.

**Understand a platform before fixing it:** When a file system, server, or operating system
causes a second bug, stop and find out how it works and why both bugs exist.
Then ask whether xflock uses it in a way that invites them, and whether another design
makes the whole group impossible.
Handle case by case only what remains: real bugs and real limits of that platform.
Slow test runs confirm such a model. They do not replace it.

**Compatibility goes one way (from `f02` onward):** Moving from `f01` (`v0.1`/`v0.2`) to
`f02` (`v0.3`) is a **breaking, non-rolling container-layout cutover** (pre-1.0): `f02`
moves all protocol state inside `<lock>/` with `<lock>/.xflock-f02`, does not read `f01`
records, and refuses legacy `f01` lock directories instead of sharing a lock path with
`f01` callers.
Starting from `f02`, every later record format (`f03`, `f04`, …) keeps the `f02` container
layout and reads every earlier record format from `f02` through its own tag.
An older `f(n)` peer (`n >= 2`, for example `f02`) does not have to understand what a
newer `f(n+1)` peer (for example `f03`) writes: it treats an `f(n+1)` record as an
unreadable, unsupported lock (`holder_state="invalid"`, with no `holder_token`) and
reports that it needs an upgrade.
Live mutual exclusion still holds while an `f(n+1)` holder releases normally, but mixed
formats degrade crash handling and diagnosis:

- **Same-host mixed formats** (local disks, NFS, or non-Linux SMB): an `f(n)` peer cannot
  inspect or auto-reclaim a crashed same-host `f(n+1)` holder.
- **Multi-host NFS and non-Linux SMB** (where cross-host auto-reclaim is already disabled
  by `XF-LIV-01`, and Linux SMB skips inspection altogether under `XF-INS-05`): on timeout
  against a held or crashed `f(n+1)` lock, an `f(n)` peer cannot inspect the owner record
  and fails with `holder_state="invalid"` and no `holder_token` instead of naming the
  holder for operator recovery.

Because of that, bumping the record format from `f02` onward (for example, `f02` to
`f03`) across shared hosts or processes requires a **two-phase rolling upgrade**:

1. **Phase 1 (deploy readers):** Deploy the new release across all hosts on the share
   while keeping writers emitting `f(n)`, so every host can read `f(n+1)` before any host
   writes it.
2. **Phase 2 (enable writers):** Enable `f(n+1)` writes only after no `f(n)` peers remain
   on the share.

Do not add rules or code for more than that.

**Fix rounds are quick:** Resolve as many corner cases as possible, each with:

- a test that fails without the fix;
- the smallest change, in the place that already owns the rule;
- no new option, abstraction, or tool that only one case needs.

**A senior review follows each batch of fixes:** Check `tbd policy show` for the
`subagents` grant.
When `subagents` is granted, delegate a review of the code as a whole to a strong-tier
reviewer separate from the author, following `tbd guidelines agent-model-tiers`.
When `subagents` is not granted, a human reviewer does it.
Besides correctness, the review weighs every simplification against user impact and asks:

- What can xflock refuse or drop, so that the code for it goes away? *Which real use
  would that break?*
- What can be removed, merged, or said in one place?
- Would a different approach make a whole group of these cases impossible?
- Can each handled case occur on a supported system, and what harm would it do?
- Are the tests and tools in proportion to what they protect?

Do this review before a pull request leaves draft.
Do it earlier, and stop adding fixes, when the same area needs a third fix, when a fix adds
a special case on top of another one, or when a fix breaks an earlier one.
Its findings are handled like any others: done now, or tracked as a bead with a reason.
"Nothing to simplify" is a valid result.

**What deserves code:**

- Anything that can give a lock two holders, remove a live lock, or leave a lock stuck:
  always.
- Anything else: if it was observed, or is documented for a supported system, and a user
  would notice it.
- The rest: name it as a known limit, or track it as a bead.
  Do not write code for it.

Never give up safety, or agreement between the three languages, to save code.
Where a platform makes them differ, the
[platform matrix](../conformance/fs-policy-matrix.md) says so.

A change is finished when a fix round finds nothing serious and the review after it finds
nothing worth simplifying.

## Cross-Language Maintenance Modes

Use one of two maintenance modes depending on whether a change alters `xflock`
observable behavior:

### Mode A: Single-Language Stabilization

For internal refactors, performance work, bug fixes restricted to one language's
deviant behavior, or toolchain updates that leave `xflock` wire semantics
unchanged:

1. Implement the change and add targeted native unit or regression tests in that
   language.
2. Run the language's scoped gate (`make python-check`, `make rust-check`, or
   `make ts-check`).
3. Verify zero parity drift across all three implementations:

   ```shell
   make check
   make conformance
   make diff-fuzz
   ```

4. Confirm that `make verify-package` passes.

### Mode B: Cross-Language Spec or Behavioral Update

For any change to `xflock` behavior, edge-case handling, or fault recovery across
implementations:

1. Update [docs/xflock-spec.md](xflock-spec.md) (and assign or update `XF-*` IDs if
   normative).
2. Implement the behavior in Python (`python/src/xflock/`), regenerate Tier 1 JSON
   vectors via `devtools/generate_vectors.py`, audit vector diffs against
   `docs/xflock-spec.md`, and update `conformance/scenarios/` or
   `conformance/faults/catalog.json` as needed.
3. Run **empirical pre-port verification** by executing the updated conformance suite
   against the existing Rust and TypeScript implementations *before* modifying port code
   so already-compliant code absorbs only the new tests and real gaps surface cleanly.
4. Apply the required fixes in `rust/` and `typescript/`, updating
   [conformance/fs-policy-matrix.md](../conformance/fs-policy-matrix.md) and
   [docs/xflock-notes.md](xflock-notes.md) if any OS boundary changes.
5. Give each new Python lock test either a fault in `conformance/faults/catalog.json` that
   names it, or a row in `conformance/test-mapping/test-mapping.json` that says what covers
   it in Rust and TypeScript. `make check-test-mapping` fails until it has one of the two.
   It derives everything else from the sources, so there is nothing to refresh.
6. Run the full verification gate (`make check`, `make conformance`, `make diff-fuzz`,
   and `make verify-package`) and the network-filesystem checks in
   [network-fs-qa.md](network-fs-qa.md).

## Supply-Chain Hardening

See [SUPPLY-CHAIN-SECURITY.md](../SUPPLY-CHAIN-SECURITY.md) for the repository-wide
14-day dependency cool-off and lockfile policy across all ecosystems:

- **Python:** `python/uv.toml` is the single source of truth for `required-version` and
  `exclude-newer = "14 days"`. Both `Makefile` (`unexport UV_EXCLUDE_NEWER`) and CI set
  `UV_CONFIG_FILE` to `python/uv.toml`. Builds sync `--only-group build` and run
  `uv build --clear --no-build-isolation --offline`.
- **Rust:** `rust/Cargo.lock` and `rust/rust-toolchain.toml` are committed, builds and
  tests use `--locked`, and `rust/deny.toml` (`cargo deny check`) enforces license,
  advisory, and dependency-graph rules.
- **TypeScript:** `typescript/pnpm-workspace.yaml` enforces `minimumReleaseAge: 20160`
  (14 days), `ignoreScripts: true`, and `blockExoticSubdeps: true`, with
  `pnpm-lock.yaml` checked via `--frozen-lockfile`.

## Testing on Network Filesystems

See [network-fs-qa.md](network-fs-qa.md) for loopback NFS/SMB, disk-format,
power-cut durability, and multi-host QEMU VM verification commands across Python, Rust,
TypeScript, and mixed workloads.

## Publishing Releases

See [publishing.md](publishing.md) for the unified single-version multi-channel release
process across PyPI, crates.io, and npm.

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
