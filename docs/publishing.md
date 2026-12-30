# Publishing Releases

`xflock` publishes synchronized Python (**PyPI**), Rust (**crates.io**), and TypeScript
(**npm**) releases plus a matching GitHub Release from one unified GitHub Actions
workflow: [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Single Version Authority and Artifact Manifests

Root [`VERSION`](../VERSION) is the single version authority shared across all three
ecosystems, and the only version edited by hand:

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
contract (also in `make check`) and cleanly separates **immutable build-and-validation
artifact manifests** (`xflock-artifact-manifest/v1`, recording exact SHA-256 digests and
sizes of every `.whl`, `.tar.gz`, `.crate`, and `.tgz` artifact, and rejecting any
publication-status fields) from **per-channel publication evidence**.
With `--artifacts-dir` it also requires exactly those four files under their exact names
(only `release-manifest.json` and `release-notes.md` may be next to them), and rejects an
archive that lacks a file of the package or contains any other.
`--write-manifest` records the commit that is checked out, and fails if a tracked file has
changed:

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

The workflow has no permissions at the top level (`permissions: {}`; each job names the
ones it needs) and runs with `cache-mode: none`, gating every publish job on verified
artifacts, 3-way conformance and interop on Linux, and the live network-filesystem suite
([`.github/workflows/verify-network-fs.yml`](../.github/workflows/verify-network-fs.yml):
simultaneous 3-language `XFLOCK_IMPL=mixed` loopback NFSv4.2/4.1/3, Linux SMB 3.0, Windows
SMB 3.1.1 UNC share, and local disk-format runs, plus Python-specific stale-cache, SMB
client anomaly, and separate-host QEMU VM checks):

- **Rehearsal mode (`workflow_dispatch`, default `publish=false`):** Read-only full
  rehearsal that runs `verify_release_plan.py`, builds and verifies the Python wheel and
  sdist (`verify_package.py`), Rust `.crate` (`verify_rust_package.py --out-dir
  release-dist/rust` and `cargo-semver-checks` gated on an existing crates.io baseline),
  and npm `.tgz` (`verify_ts_package.py` and `publint`), writes and verifies the SHA-256
  artifact manifest, executes 3-way conformance and interop against the exact built
  artifacts, checks that Cargo packages the crate a second time with the same bytes, and
  runs `verify-network-fs.yml` without publishing to any registry.
- **Publish mode (`push` tag `v*` on `main`, or `workflow_dispatch` with `publish=true`
  on a verified `v*` tag on `main`):** Runs the same verification gates and then
  executes all publication channels from that single verified `release-dist` artifact
  set:
  - **`pypi`:** Promotes the exact verified wheel and sdist bytes in a checkout-free job
    via OIDC Trusted Publishing.
  - **`crates`:** Cargo cannot upload a prebuilt archive, so the job packages the
    verified commit again, requires the same bytes as the verified `.crate`, and only
    then gets a registry token and runs `cargo publish --locked --no-verify` via
    crates.io Trusted Publishing. No dependency code is compiled in this job.
  - **`npm`:** Promotes the exact verified `.tgz` bytes in a checkout-free job via npm
    OIDC Trusted Publishing with provenance.
  - **`github`:** Always waits for `build-and-verify`, `verify-network-fs`, and all
    three registry publish jobs to succeed, then creates the GitHub Release attaching
    the verified artifacts, immutable `release-manifest.json`, and extracted
    `CHANGELOG.md` notes.

## Release Security and Trusted Publishing

All four publication jobs in `.github/workflows/release.yml` run inside the protected
GitHub **`release`** environment and publish via tokenless **OIDC Trusted Publishing**
across all three registries:

1. **GitHub repository protections (`jlevy/xflock`):**
   - **`release` GitHub Environment:** Required reviewer `jlevy`,
     `prevent_self_review: false`, `can_admins_bypass: false`, and custom deployment
     policy allowing only tags matching `v*`. Every publish run pauses for explicit
     approval twice: first before the three parallel registry publish jobs, then before
     creating the GitHub Release.
   - **`Protect release tags` ruleset:** Protects `refs/tags/v*` against `update` and
     `deletion` with no bypass actors so published tags stay immutable.
   - **Zero stored secrets in steady state:** Neither PyPI, crates.io, nor npm requires a
     long-lived secret on GitHub once Trusted Publishing is bound. Confirm zero secrets
     remain with:

     ```shell
     gh api repos/jlevy/xflock/environments/release/secrets
     ```

2. **Registry Trusted Publishers (all bound to the same coordinates):**
   - **Repository:** `jlevy/xflock`
   - **Workflow:** `release.yml`
   - **Environment:** `release`
   - **PyPI:** [PyPI Trusted Publisher](https://pypi.org/manage/project/xflock/settings/publishing/)
     (`uv publish --trusted-publishing always`)
   - **crates.io:** [crates.io Trusted Publisher](https://crates.io/crates/xflock/settings)
     (OIDC token exchange in `publish-crates`, automatically revoked at step exit;
     `cargo-semver-checks` runs automatically against the published baseline on every
     release after `v0.1.0`)
   - **npm:** [npm Trusted Publisher](https://www.npmjs.com/package/xflock/access)
     (`npm publish --provenance --access public`)
3. **Temporary bootstrap or emergency token hygiene:**
   `release.yml` falls back to `CARGO_REGISTRY_TOKEN` or `NPM_TOKEN` environment secrets
   only when present (used once for initial `v0.1.0` crate/package creation before
   crates.io and npm allow binding a Trusted Publisher, or in an emergency recovery).
   Whenever a temporary token is ever added, delete it from GitHub immediately after the
   run (`gh secret delete <NAME> --repo jlevy/xflock --env release`), revoke the token in
   the registry UI, and verify `environments/release/secrets` reports `total_count: 0`.

## End-to-End Release Procedure

Every release (`v0.1.1+`) follows the same synchronized sequence across Python, Rust,
TypeScript, and GitHub Releases:

1. **Bump version and update `CHANGELOG.md` via PR:**

   ```shell
   python3 devtools/set_version.py X.Y.Z
   # Add a dated `## [X.Y.Z] - YYYY-MM-DD` section to CHANGELOG.md.
   ```

   Run full local verification before opening the PR:

   ```shell
   make check
   make conformance
   make diff-fuzz
   make verify-package
   UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked \
     python devtools/verify_release_plan.py --expect-tag "v$(cat VERSION)"
   git diff --exit-code
   ```

   Open the PR, verify all CI checks pass across Linux, macOS, and Windows, and merge to
   `main`.

2. **Confirm `main` is clean, aligned, and green across all OSes:**

   ```shell
   git checkout main
   git pull --ff-only origin main
   git status
   UV_CONFIG_FILE="$PWD/python/uv.toml" uv run --project python --locked \
     python devtools/verify_release_plan.py \
     --expect-tag "v$(cat VERSION)" --check-main-ancestry
   gh run list --repo jlevy/xflock --branch main --workflow ci.yml --limit 3
   gh api repos/jlevy/xflock/environments/release/secrets
   ```

   `ci.yml` on `main` covers macOS and Windows (which `release.yml` does not), and
   `verify_release_plan.py` verifies `VERSION`, manifests, `CHANGELOG.md`, `main`
   ancestry, and that no package README contains `"no published release yet"`.

3. **Rehearse `release.yml` when release tooling changed:**
   Required after every change to `.github/workflows/release.yml`, `devtools/verify_*.py`,
   or pinned release toolchains:

   ```shell
   gh workflow run release.yml --repo jlevy/xflock --ref main -f publish=false
   gh run watch --repo jlevy/xflock --exit-status
   ```

   When no rehearsal is required, confirm the network-filesystem checks are green on
   `main` as described in [network-fs-qa.md](network-fs-qa.md#before-a-release).

4. **Tag and push `vX.Y.Z` on `main`:**

   ```shell
   NEW_TAG="v$(cat VERSION)"
   git tag -a "${NEW_TAG}" -m "Release ${NEW_TAG}"
   git push origin "${NEW_TAG}"
   ```

5. **Monitor verification gates and approve the `release` environment:**
   Check the triggered run (~5 minutes for `build-and-verify`; ~10–11 minutes for all
   five `verify-network-fs` jobs including Windows SMB 3.1.1 and the multi-host QEMU VM
   lab):

   ```shell
   RUN_ID="$(gh run list --repo jlevy/xflock --workflow release.yml --limit 1 --json databaseId --jq '.[0].databaseId')"
   gh run view "${RUN_ID}" --repo jlevy/xflock
   gh api "repos/jlevy/xflock/actions/runs/${RUN_ID}/pending_deployments" \
     --jq '.[] | {env: .environment.name, current_user_can_approve}'
   ```

   Once `build-and-verify` and `verify-network-fs` succeed and `release` is waiting,
   approve **Gate 1** (PyPI, crates.io, and npm in parallel) either in the GitHub Actions
   UI (**Review deployments → `release` → Approve and deploy**) or via `gh api` (agents
   must have explicit owner confirmation in the current session before calling this):

   ```shell
   ENV_ID="$(gh api repos/jlevy/xflock/environments/release --jq '.id')"
   gh api -X POST "repos/jlevy/xflock/actions/runs/${RUN_ID}/pending_deployments" --input - <<EOF
   {
     "environment_ids": [${ENV_ID}],
     "state": "approved",
     "comment": "Approved v$(cat VERSION) registry publish (PyPI, crates.io, npm)"
   }
   EOF
   ```

   When all three registry publish jobs finish (~10–20 seconds), `github-release` pauses
   at **Gate 2** on the `release` environment; approve it the same way and watch the run
   finish cleanly:

   ```shell
   gh api -X POST "repos/jlevy/xflock/actions/runs/${RUN_ID}/pending_deployments" --input - <<EOF
   {
     "environment_ids": [${ENV_ID}],
     "state": "approved",
     "comment": "Approved v$(cat VERSION) GitHub Release creation"
   }
   EOF
   gh run watch "${RUN_ID}" --repo jlevy/xflock --exit-status
   ```

6. **Verify all four live channels:**

   ```shell
   VERSION="$(cat VERSION)"

   # Python (PyPI):
   uv run --isolated --no-project --exclude-newer-package xflock=false \
     --with "xflock==${VERSION}" \
     python -c "import xflock; print(xflock.__version__)"

   # Rust (crates.io):
   cargo info xflock
   # or:
   curl -sS -A 'xflock-release-verify (https://github.com/jlevy/xflock)' \
     https://crates.io/api/v1/crates/xflock | \
     python3 -c 'import json,sys; d=json.load(sys.stdin)["crate"]; print(d["max_version"])'

   # TypeScript (npm):
   npm view xflock version dist.tarball

   # GitHub Release:
   gh release view "v${VERSION}" --repo jlevy/xflock \
     --json tagName,url,assets --jq '{tagName, url, assets: [.assets[].name]}'
   ```

7. **Post-release hygiene:**
   - Confirm zero secrets remain on `release` (`gh api repos/jlevy/xflock/environments/release/secrets`
     returns `total_count: 0`).
   - Update cross-version wire-compatibility or refusal tests under `conformance/tests/`
     when adding a new wire format or minor release.
   - Close release tracking beads and run `tbd sync`.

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
- **npm or crates.io has the version, but its job is recorded as failed** (a lost
  response, a lost runner, or the time limit): Re-running the job fails every time,
  because both registries refuse a version that exists.
  PyPI accepts the same files again, so its job can be re-run.
  First re-run the other failed jobs until every registry has the version.
  Then compare what npm and crates.io serve with the verified artifacts of the run:

  ```shell
  version=X.Y.Z
  gh run download <run-id> --name release-dist --dir release-dist
  curl -sSfL -o npm.tgz "https://registry.npmjs.org/xflock/-/xflock-$version.tgz" &&
    cmp npm.tgz release-dist/typescript/*.tgz && echo "npm: same file"
  curl -sSfL -o crates-io.crate \
    "https://static.crates.io/crates/xflock/xflock-$version.crate" &&
    cmp crates-io.crate release-dist/rust/*.crate && echo "crates.io: same file"
  ```

  If `curl` reports an error, nothing was compared: run its command again.
  If both commands print `same file`, create the GitHub Release by hand, because its job
  waits for all three registry jobs to succeed (add `--prerelease` for a prerelease):

  ```shell
  gh release create "v$version" --verify-tag --title "v$version" \
    --notes-file release-dist/release-notes.md \
    release-dist/python/* release-dist/typescript/* release-dist/rust/* \
    release-dist/release-manifest.json
  ```

  If `cmp` says that the files differ or that one is shorter, treat the version as
  defective (last entry).
- **One registry refuses the upload because of its publisher settings:** The three
  registry jobs run in parallel, so the other two can already have published.
  Correct the setting at that registry, then re-run the failed job as above.
- **Defective artifact already published:** Yank the defective version on PyPI and
  crates.io, deprecate it on npm, note it in the GitHub Release, fix on `main`, bump
  the version with `devtools/set_version.py`, and cut a patch release (`vX.Y.(Z+1)`).

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
