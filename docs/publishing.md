# Publishing Releases

Publish the Python `xflock` package to [**PyPI**](https://pypi.org/) from GitHub
Actions, using [uv-dynamic-versioning](https://github.com/ninoseki/uv-dynamic-versioning/)
and [`.github/workflows/publish.yml`](../.github/workflows/publish.yml).

Pushing a `vX.Y.Z` tag on `main` triggers an isolated read-only release build, validates
the wheel and sdist, runs the full network-filesystem verification suite
([`.github/workflows/verify-network-fs.yml`](../.github/workflows/verify-network-fs.yml)),
promotes the exact verified bytes to PyPI via OIDC Trusted Publishing in a checkout-free
job, and creates the matching GitHub Release.
Manual `workflow_dispatch` rehearses `build-and-verify` and `verify-network-fs` without
publishing.

## First-Time PyPI Setup

1. Sign in to [pypi.org](https://pypi.org/).
2. Register `jlevy/xflock` under
   [PyPI Trusted Publisher Management](https://pypi.org/manage/account/publishing/):
   - PyPI project name: `xflock`
   - Owner: `jlevy`
   - Repository: `xflock`
   - Workflow name: `publish.yml`
   - Environment name: leave blank until a `pypi` GitHub Environment is configured and
     uncommented in `.github/workflows/publish.yml`.

## Pre-Release Checklist

1. Confirm `main` is up to date and clean:

   ```shell
   git checkout main
   git pull origin main
   git status
   ```

2. Run the full local verification and package rehearsal:

   ```shell
   make check
   make verify-package
   git diff --exit-code
   ```

3. Run the network-filesystem release checks described in
   [network-fs-qa.md](network-fs-qa.md#before-a-release) (or rehearse `publish.yml` via
   `workflow_dispatch` on `main`).
4. Confirm CI is green on `main`:

   ```shell
   gh run list --branch main --limit 3
   ```

5. Tag and push using [semantic versioning](https://semver.org/) (beginning with
   `v0.1.0`):

   ```shell
   NEW_TAG="v0.1.0"
   git tag "${NEW_TAG}"
   git push origin "${NEW_TAG}"
   ```

6. Watch the release workflow and verify the published package in an isolated clean
   environment:

   ```shell
   gh run list --workflow=publish.yml --limit 1
   gh run watch
   uv run --isolated --no-project --exclude-newer-package xflock=false --with "xflock==0.1.0" \
     python -c "import xflock; print(xflock.__version__)"
   ```

## Recovery

- **Build or verification failed (nothing published):** Fix on `main` and cut a new
  commit. Only delete and recreate a tag if nothing was published.
- **Transient publish or GitHub Release failure:** `build-and-verify` retains `dist/` for
  7 days. Use **Re-run failed jobs** in GitHub Actions to retry with the exact verified
  artifacts; never move a tag after publication.
- **Defective artifact already published:** Yank the defective version on PyPI, note it
  in the GitHub Release, fix on `main`, and cut a patch release (`vX.Y.(Z+1)`).

*(Future Rust crates.io and TypeScript npm release channels will follow the same
build-once, verified-artifact, OIDC trusted-publishing model.)*

<!-- This document follows common-doc-guidelines.md.
See github.com/jlevy/practical-prose and review guidelines before editing.
-->
