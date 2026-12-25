# Publishing Releases

`xflock` publishes synchronized Python (**PyPI**), Rust (**crates.io**), and TypeScript
(**npm**) releases plus a matching GitHub Release from one unified GitHub Actions
workflow: [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Single Version Authority and Artifact Manifests

Root [`VERSION`](../VERSION) is the single version authority (tentative decision
`xf-x4ze`) shared across all three ecosystems, and the only version edited by hand:

- **Git tag:** `v<VERSION>` (for example, `v0.1.0`)
- **Python (`python/pyproject.toml`):** no copy; derived from the Git tag via
  `uv-dynamic-versioning`
- **Rust (`rust/Cargo.toml` and `rust/Cargo.lock`):** the version of the `xflock`
  package matches `VERSION`
- **TypeScript (`typescript/package.json`):** `version` matches `VERSION`
- **Release notes ([`CHANGELOG.md`](../CHANGELOG.md)):** contains a non-empty
  `## [<VERSION>]` section

A version is `X.Y.Z` or `X.Y.Z-(alpha|beta|rc).N`. No other prerelease form is accepted,
because these are the ones that PyPI, npm, and crates.io sort in the same order.

To change the version, run [`devtools/set_version.py`](../devtools/set_version.py),
which writes `VERSION` and its three copies, then add the changelog section:

```shell
python3 devtools/set_version.py X.Y.Z   # then write "## [X.Y.Z]" in CHANGELOG.md
```

[`devtools/verify_release_plan.py`](../devtools/verify_release_plan.py) enforces this
contract (also in `make check`) and cleanly separates **immutable build-and-validation artifact manifests**
(`xflock-artifact-manifest/v1`, recording exact SHA-256 digests and sizes of every
`.whl`, `.tar.gz`, `.crate`, and `.tgz` artifact, and rejecting any publication-status
fields) from **per-channel publication evidence**:

```shell
# Verify version agreement, tag, main ancestry, Rust manifest, and CHANGELOG.md:
UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked \
  python devtools/verify_release_plan.py \
  --expect-tag "v$(cat VERSION)" --check-main-ancestry

# Build-stage manifest generation (after building all artifacts into release-dist/):
UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked \
  python devtools/verify_release_plan.py \
  --expect-tag "v$(cat VERSION)" \
  --artifacts-dir release-dist --write-manifest artifact-manifest.json

# Checkout-pinned publish-stage verification against the frozen manifest (as run by
# `publish-crates`; checkout-free jobs `publish-pypi`, `publish-npm`, and `github-release`
# run the equivalent SHA-256 and metadata checks with stdlib Python inline):
python3 devtools/verify_release_plan.py --manifest-only \
  --expect-tag "v$(cat VERSION)" \
  --expect-version "$(cat VERSION)" --expect-commit "$(git rev-parse HEAD)" \
  --artifacts-dir release-dist --verify-manifest artifact-manifest.json

# Extract the exact GitHub Release body from CHANGELOG.md:
UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked \
  python devtools/verify_release_plan.py --extract-notes "$(cat VERSION)"
```

## Workflow Modes (`.github/workflows/release.yml`)

The workflow runs with top-level read-only permissions and `cache-mode: none`, gating
every publish job on verified artifacts, 3-way Linux/macOS conformance and interop, and
the live network-filesystem suite
([`.github/workflows/verify-network-fs.yml`](../.github/workflows/verify-network-fs.yml):
simultaneous 3-language `XFLOCK_IMPL=mixed` loopback NFSv4.2/4.1/3, SMB 3.0, and local
disk-format runs, plus Python-specific stale-cache, SMB client anomaly, and
separate-host QEMU VM checks):

- **Rehearsal mode (`workflow_dispatch`, default `publish=false`):** Read-only full
  rehearsal that runs `verify_release_plan.py`, builds and verifies the Python wheel and
  sdist (`verify_package.py`), Rust `.crate` (`verify_rust_package.py --out-dir
  release-dist/rust` and `cargo-semver-checks` gated on an existing crates.io baseline),
  and npm `.tgz` (`verify_ts_package.py` and `publint`), writes and verifies the SHA-256
  artifact manifest, executes 3-way conformance and interop against the exact built
  artifacts, and runs `verify-network-fs.yml` without publishing to any registry.
- **Publish mode (`push` tag `v*` on `main`, or `workflow_dispatch` with `publish=true`
  on a verified `v*` tag on `main`):** Runs the same verification gates and then
  executes all publication channels from that single verified `release-dist` artifact
  set:
  - **`pypi`:** Promotes the exact verified wheel and sdist bytes in a checkout-free job
    via OIDC Trusted Publishing.
  - **`crates`:** Runs checkout-pinned `cargo publish --locked` on the verified commit
    (Cargo repackages from the verified tree, distinct from wheel and npm byte
    promotion) via crates.io Trusted Publishing.
  - **`npm`:** Promotes the exact verified `.tgz` bytes in a checkout-free job via npm
    OIDC Trusted Publishing with provenance.
  - **`github`:** Always waits for `build-and-verify`, `verify-network-fs`, and all
    three registry publish jobs to succeed, then creates the GitHub Release attaching
    the verified artifacts, immutable `release-manifest.json`, and extracted
    `CHANGELOG.md` notes.

## Pre-`v0.1.0` Trusted-Publisher Bootstrap Checklist

Complete these one-time registry bootstrap steps before cutting the first synchronized
`v0.1.0` release:

1. **GitHub `release` Environment and PyPI (`xf-gk07`):**
   - Configure the `release` GitHub Environment on `jlevy/xflock` (with required
     reviewers and deployment-branch/tag protection) and uncomment `environment: release`
     on the four privileged publish jobs in `.github/workflows/release.yml` before
     tagging `v0.1.0`.
   - Sign in to [pypi.org](https://pypi.org/) and register `jlevy/xflock` under
     [PyPI Trusted Publisher Management](https://pypi.org/manage/account/publishing/)
     (Pending Publisher for project `xflock`, owner `jlevy`, repository `xflock`,
     workflow `release.yml`, environment `release`).
2. **crates.io:**
   - Because crates.io requires a crate to exist before binding a Trusted Publisher,
     store a short-lived crate-scoped `publish-new` bootstrap token as the
     `CARGO_REGISTRY_TOKEN` secret on the `release` GitHub Environment for the initial
     `v0.1.0` publish of `xflock`.
   - Immediately bind the crates.io Trusted Publisher for `jlevy/xflock` (`release.yml`,
     environment `release`) and revoke/delete `CARGO_REGISTRY_TOKEN`.
   - `cargo-semver-checks` is gated automatically on an existing published crates.io
     baseline so `v0.1.0` passes cleanly and subsequent releases enforce SemVer checks.
3. **npm:**
   - Because npm requires a package to exist before binding Trusted Publishing, store a
     short-lived granular automation token as the `NPM_TOKEN` secret on the `release`
     GitHub Environment for the initial `v0.1.0` publish of `xflock`.
   - Immediately bind npm Trusted Publishing (OIDC with provenance) for `jlevy/xflock`
     (`release.yml`, environment `release`) and revoke/delete `NPM_TOKEN`.

## Pre-Release Checklist

1. Confirm `main` is up to date, clean, and has aligned `VERSION`, manifests, and
   `CHANGELOG.md`:

   ```shell
   git checkout main
   git pull origin main
   git status
   UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked \
     python devtools/verify_release_plan.py --check-main-ancestry
   ```

2. Run the full local verification, 3-way conformance, differential fuzzing, and
   offline packaged-artifact checks:

   ```shell
   make check
   make conformance
   make diff-fuzz
   make verify-package
   git diff --exit-code
   ```

3. Run the network-filesystem release checks in
   [network-fs-qa.md](network-fs-qa.md#before-a-release) (or trigger a `release.yml`
   rehearsal via `workflow_dispatch` with `publish=false` on `main`).
4. Confirm CI is green on `main`:

   ```shell
   gh run list --branch main --limit 3
   ```

5. Tag and push using [Semantic Versioning](https://semver.org/) matching `VERSION`
   (beginning with `v0.1.0`):

   ```shell
   NEW_TAG="v$(cat VERSION)"
   git tag -a "${NEW_TAG}" -m "Release ${NEW_TAG}"
   git push origin "${NEW_TAG}"
   ```

6. Watch `release.yml` and verify all three published packages in clean isolated
   environments:

   ```shell
   gh run list --workflow=release.yml --limit 1
   gh run watch

   # Python (PyPI):
   uv run --isolated --no-project --exclude-newer-package xflock=false \
     --with "xflock==$(cat VERSION)" \
     python -c "import xflock; print(xflock.__version__)"

   # Rust (crates.io):
   cargo info xflock

   # TypeScript (npm):
   npm view xflock version
   ```

## Recovery

- **Build, conformance, or network-FS verification failed (nothing published):** Fix on
  `main` and cut a new commit. Delete and recreate a tag only when zero channels have
  published.
- **Transient single-channel or GitHub Release failure:** Never move or delete a tag
  after any channel publishes, and do not trigger a fresh rebuild run (which would mint
  a new artifact identity). Use GitHub Actions’ **Re-run failed jobs**
  (`gh run rerun <run-id> --failed`) within the 7-day artifact retention window so only
  the failed publish job(s) and downstream `github-release` re-execute against the exact
  original verified `release-dist` artifact ID and `release-manifest.json` SHA-256
  digest. If the 7-day artifact window expires before recovery completes, verify which
  registries already received `vX.Y.Z`, cut a new patch release if needed, or verify
  registry publication evidence explicitly before manually creating the GitHub Release.
- **Defective artifact already published:** Yank the defective version on PyPI and
  crates.io, deprecate it on npm, note it in the GitHub Release, fix on `main`, bump
  the version with `devtools/set_version.py`, and cut a patch release (`vX.Y.(Z+1)`).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
