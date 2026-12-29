import re
import textwrap
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
README_PATH = REPO_ROOT / "README.md"
PYTHON_README_PATH = REPO_ROOT / "python" / "README.md"
MAKEFILE_PATH = REPO_ROOT / "Makefile"
WORKFLOWS_DIR = REPO_ROOT / ".github" / "workflows"
CI_WORKFLOW_PATH = WORKFLOWS_DIR / "ci.yml"
RELEASE_WORKFLOW_PATH = WORKFLOWS_DIR / "release.yml"
LEGACY_PUBLISH_WORKFLOW_PATH = WORKFLOWS_DIR / "publish.yml"
VERIFY_NETWORK_FS_WORKFLOW_PATH = WORKFLOWS_DIR / "verify-network-fs.yml"

EXPECTED_PUBLISH_BASE_GUARD = (
    "((github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')) "
    "|| (github.event_name == 'workflow_dispatch' && inputs.publish == true "
    "&& startsWith(github.ref, 'refs/tags/v')))"
)

EXPECTED_GITHUB_RELEASE_GUARD = (
    "${{ !cancelled() && !failure() "
    "&& needs.build-and-verify.result == 'success' "
    "&& needs.verify-network-fs.result == 'success' "
    "&& needs.publish-pypi.result == 'success' "
    "&& needs.publish-npm.result == 'success' "
    "&& needs.publish-crates.result == 'success' "
    f"&& {EXPECTED_PUBLISH_BASE_GUARD} }}}}"
)

_WRITE_PERMISSION_RE = re.compile(
    r"^\s+[A-Za-z0-9_-]+:\s*write(?:\s*(?:#.*))?$",
    re.MULTILINE,
)
# What release.yml must not contain anywhere: each can skip a check or hide its failure.
_DISABLES_A_CHECK_RE = re.compile(
    r"continue-on-error|\|\| *(?:true|:)|set \+e|--allow-dirty|pull_request_target|^ {5,}(?:- )?if:"
    # `shell: bash {0}` drops the `-e` of the default shell.
    r"|\bshell[\"']? *:",
    re.MULTILINE,
)
_MANIFEST_HASH_CHECK_RE = re.compile(
    r"""^ +printf '%s  (?:release-dist|%s)/release-manifest\.json\\n' "\$EXPECTED_MANIFEST_SHA256\""""
    r"""(?: "\$RELEASE_DIST")? \| sha256sum -c -$""",
    re.MULTILINE,
)
_FILE_HASH_CHECK_RE = re.compile(
    r'^ +assert hashlib\.sha256\(data\)\.hexdigest\(\) == entry\["sha256"\],', re.MULTILINE
)
_PACKAGE_AND_COMPARE = """
        run: |
          set -euo pipefail
          crate="xflock-$EXPECTED_VERSION.crate"
          cargo package --manifest-path rust/Cargo.toml --locked --no-verify
          sha256sum "rust/target/package/$crate"
          cmp "rust/target/package/$crate" "$RELEASE_DIST/rust/$crate"
"""
_RUN_ALL_TEST_SUITES = """
          XFLOCK_REQUIRE_NAMESPACE_TESTS: "1"
          XFLOCK_CONFORMANCE_DIR: ${{ github.workspace }}/conformance
        run: |
          set -euo pipefail
          uv run --project python --locked pytest python/tests
          cargo test --manifest-path rust/Cargo.toml --locked
          pnpm --dir typescript run test:coverage
"""
_PUBLISH_COMMANDS = [
    "run: uv publish --trusted-publishing always release-dist/python/*",
    'npm publish --provenance --access public "${extra_args[@]}" release-dist/typescript/*.tgz',
    "cargo publish --manifest-path rust/Cargo.toml --locked --no-verify",
    '["cargo", "publish", "--manifest-path", "rust/Cargo.toml", "--locked", "--no-verify"],',
]
_FENCE_OPEN_RE = re.compile(r"^(?P<indent>[ \t]*)(?P<fence>`{3,})python(?:\s.*)?$")
_BLOCK_SCALAR_HEADER_RE = re.compile(r":\s*[|>][+-]?\d*(?:\s+#.*)?$")
_USES_RE = re.compile(
    r"""(?:^[\s{-]+|[{,]\s*)(?:["']?uses["']?)\s*:\s*(?P<quote>["']?)(?P<ref>[^"'\s#,}]+)(?P=quote)"""
)
_PINNED_ACTION_RE = re.compile(
    r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$"
)
_LOCAL_WORKFLOW_RE = re.compile(r"^\./\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$")


def _extract_python_blocks(markdown: str, source_name: str) -> list[tuple[int, str]]:
    """Extract all fenced ```python blocks (including list-indented ones) as (line_no, code)."""
    blocks: list[tuple[int, str]] = []
    lines = markdown.splitlines()
    i = 0
    while i < len(lines):
        match = _FENCE_OPEN_RE.match(lines[i])
        if not match:
            i += 1
            continue
        indent = match.group("indent")
        fence = match.group("fence")
        close_re = re.compile(rf"^{re.escape(indent)}{re.escape(fence)}[ \t]*$")
        start_line = i + 2  # 1-based line number of first code line
        i += 1
        body: list[str] = []
        while i < len(lines) and not close_re.match(lines[i]):
            body.append(lines[i])
            i += 1
        assert i < len(lines), f"Unclosed ```python fence starting near {source_name}:{start_line}"
        blocks.append((start_line, textwrap.dedent("\n".join(body))))
        i += 1
    return blocks


def _without_comment_lines(yaml_text: str) -> str:
    """Drop YAML and shell comment lines, so that a check cannot match a disabled line."""
    return "\n".join(line for line in yaml_text.splitlines() if not line.lstrip().startswith("#"))


def _split_workflow_top_level_sections(yaml_text: str) -> dict[str, str]:
    """Split a GitHub Actions workflow file into top-level key -> indented block text."""
    sections: dict[str, list[str]] = {}
    current_key: str | None = None
    for line in yaml_text.splitlines():
        if line and not line[0].isspace() and not line.startswith("#"):
            key_match = re.match(r"^([A-Za-z0-9_-]+):", line)
            if key_match:
                key = key_match.group(1)
                current_key = key
                sections[key] = [line]
                continue
        if current_key is not None:
            sections[current_key].append(line)
    return {key: "\n".join(lines) for key, lines in sections.items()}


def _parse_workflow_jobs(yaml_text: str) -> dict[str, str]:
    """Parse the `jobs:` section of a GitHub Actions workflow into {job_id: job_block}."""
    sections = _split_workflow_top_level_sections(yaml_text)
    jobs_section = sections.get("jobs")
    assert jobs_section is not None, "Workflow is missing top-level `jobs:` section"

    jobs: dict[str, list[str]] = {}
    current_job: str | None = None
    for line in jobs_section.splitlines()[1:]:
        job_match = re.match(r"^  ([A-Za-z0-9_-]+):\s*(?:#.*)?$", line)
        if job_match:
            job_id = job_match.group(1)
            current_job = job_id
            jobs[job_id] = [line]
            continue
        if current_job is not None:
            jobs[current_job].append(line)
    return {job_id: "\n".join(lines) for job_id, lines in jobs.items()}


def _extract_job_if_condition(job_block: str) -> str | None:
    match = re.search(r"^    if:\s*(.+?)(?:\s+#.*)?$", job_block, re.MULTILINE)
    return match.group(1).strip() if match else None


def _extract_job_needs(job_block: str) -> set[str]:
    match = re.search(r"^    needs:\s*(.+?)(?:\s+#.*)?$", job_block, re.MULTILINE)
    if not match:
        return set()
    raw = match.group(1).strip()
    if raw.startswith("[") and raw.endswith("]"):
        return {item.strip() for item in raw[1:-1].split(",") if item.strip()}
    return {raw}


def _extract_workflow_uses_refs(yaml_text: str) -> list[tuple[int, str]]:
    """
    Extract all YAML `uses:` action/workflow references while skipping comments and block scalars.

    Handles both block-style (`uses: owner/action@sha`) and flow-style (`{ uses: ... }`)
    mappings without mistaking `uses:` lines inside `run: |` shell scripts for actions.
    """
    refs: list[tuple[int, str]] = []
    block_scalar_indent: int | None = None

    for line_no, raw_line in enumerate(yaml_text.splitlines(), start=1):
        stripped = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip(" "))

        if block_scalar_indent is not None:
            if not stripped or indent > block_scalar_indent:
                continue
            block_scalar_indent = None

        if not stripped or stripped.startswith("#"):
            continue

        # Remove trailing YAML comment only outside quotes.
        code_part = re.sub(r"\s+#.*$", "", raw_line)
        for match in _USES_RE.finditer(code_part):
            refs.append((line_no, match.group("ref")))

        if _BLOCK_SCALAR_HEADER_RE.search(raw_line):
            block_scalar_indent = indent

    return refs


def _assert_uses_ref_is_pinned(ref: str, *, context: str) -> None:
    if _LOCAL_WORKFLOW_RE.fullmatch(ref):
        target = REPO_ROOT / ref.removeprefix("./")
        assert target.is_file(), f"{context}: local reusable workflow does not exist: {ref!r}"
        return
    assert _PINNED_ACTION_RE.fullmatch(ref), (
        f"{context}: GitHub Action reference {ref!r} must be pinned to a 40-char lowercase hex SHA"
    )


def test_uses_pin_parser_rejects_unpinned_tags_and_ignores_block_scalars():
    sample = textwrap.dedent(
        """\
        jobs:
          demo:
            steps:
              - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
              - name: Script with fake uses line
                run: |
                  echo "uses: actions/checkout@v4"
                  uses: evil/unpinned@main
              - { "uses": "actions/setup-node@v7" }
        """
    )
    extracted = _extract_workflow_uses_refs(sample)
    assert [ref for _, ref in extracted] == [
        "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
        "actions/setup-node@v7",
    ]
    _assert_uses_ref_is_pinned(extracted[0][1], context="sample")
    with pytest.raises(AssertionError, match="40-char lowercase hex SHA"):
        _assert_uses_ref_is_pinned(extracted[1][1], context="sample")


def test_all_workflows_pin_every_action_to_full_commit_sha():
    workflow_files = sorted(
        p for p in WORKFLOWS_DIR.iterdir() if p.is_file() and p.suffix in {".yml", ".yaml"}
    )
    assert {CI_WORKFLOW_PATH, RELEASE_WORKFLOW_PATH, VERIFY_NETWORK_FS_WORKFLOW_PATH} <= set(
        workflow_files
    )
    assert not LEGACY_PUBLISH_WORKFLOW_PATH.exists(), (
        "Legacy .github/workflows/publish.yml must be removed once release.yml replaces it"
    )

    total_refs = 0
    for wf in workflow_files:
        refs = _extract_workflow_uses_refs(wf.read_text(encoding="utf-8"))
        assert refs, f"{wf.name} had zero discovered `uses:` references"
        for line_no, ref in refs:
            _assert_uses_ref_is_pinned(ref, context=f"{wf.name}:{line_no}")
            total_refs += 1
    assert total_refs >= 10


def _check_one_image_and_node_version(*workflow_texts: str) -> None:
    """The rehearsal, the release and the network checks before it must run on pinned images."""
    text = "\n".join(map(_without_comment_lines, workflow_texts))
    runners = set(re.findall(r"^\s+runs-on:\s*(.+)$", text, re.MULTILINE))
    assert runners, "workflows must declare runs-on"
    ubuntu_runners = {r for r in runners if r.startswith("ubuntu-")}
    macos_runners = {r for r in runners if r.startswith("macos-")}
    windows_runners = {r for r in runners if r.startswith("windows-")}
    other_runners = runners - ubuntu_runners - macos_runners - windows_runners
    assert not other_runners, f"unexpected runner families: {sorted(other_runners)}"
    assert len(ubuntu_runners) == 1 and re.fullmatch(r"ubuntu-\d\d\.\d\d", min(ubuntu_runners)), (
        f"every Linux job of a release must run on one explicit Ubuntu image, got {sorted(ubuntu_runners)}"
    )
    if macos_runners:
        assert len(macos_runners) == 1 and re.fullmatch(r"macos-\d+", min(macos_runners)), (
            f"macOS network jobs must run on one explicit macOS image, got {sorted(macos_runners)}"
        )
    if windows_runners:
        assert len(windows_runners) == 1 and re.fullmatch(r"windows-\d{4}", min(windows_runners)), (
            f"Windows network jobs must run on one explicit Windows image, got {sorted(windows_runners)}"
        )
    node_versions = set(re.findall(r"^\s+node-version:\s*(.+)$", text, re.MULTILINE))
    assert len(node_versions) == 1 and re.fullmatch(r'"\d+\.\d+\.\d+"', min(node_versions)), (
        f"a release must use one exact Node.js version, got {sorted(node_versions)}"
    )


def _check_release_workflow(workflow_text: str) -> None:
    text = _without_comment_lines(workflow_text)
    disabled = _DISABLES_A_CHECK_RE.findall(text)
    assert not disabled, f"release.yml must not contain {disabled}"
    sections = _split_workflow_top_level_sections(text)

    _check_one_image_and_node_version(
        text, VERIFY_NETWORK_FS_WORKFLOW_PATH.read_text(encoding="utf-8")
    )

    # Top-level permissions must be strictly deny-all (`permissions: {}`).
    top_permissions = "\n".join(
        line
        for line in sections.get("permissions", "").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    )
    assert top_permissions == "permissions: {}", (
        f"release.yml must declare top-level `permissions: {{}}`, got {top_permissions!r}"
    )
    assert not _WRITE_PERMISSION_RE.search(top_permissions)

    # Release workflows must never restore or save GitHub Actions caches and must serialize per ref.
    assert "cache-mode: none" in text
    concurrency = sections.get("concurrency", "")
    assert "cancel-in-progress: false" in concurrency
    assert "queue: max" in concurrency

    # Triggers: tag pushes + workflow_dispatch with safe publish=false default (no rebuild channel bypass).
    on_section = sections.get("on", "")
    assert 'tags:\n      - "v*"' in on_section
    assert "workflow_dispatch:" in on_section
    assert "publish:" in on_section
    assert "default: false" in on_section
    assert "channels:" not in on_section, (
        "release.yml must recover failed channels via Re-run failed jobs on retained artifacts, "
        "not a rebuild-inducing channels dispatch input"
    )

    jobs = _parse_workflow_jobs(text)
    expected_jobs = {
        "build-and-verify",
        "verify-network-fs",
        "publish-pypi",
        "publish-npm",
        "publish-crates",
        "github-release",
    }
    assert set(jobs) == expected_jobs

    expected_privileged_guards = {
        "publish-pypi": EXPECTED_PUBLISH_BASE_GUARD,
        "publish-npm": EXPECTED_PUBLISH_BASE_GUARD,
        "publish-crates": EXPECTED_PUBLISH_BASE_GUARD,
        "github-release": EXPECTED_GITHUB_RELEASE_GUARD,
    }

    privileged_jobs: list[str] = []
    for job_id, block in jobs.items():
        if _WRITE_PERMISSION_RE.search(block):
            privileged_jobs.append(job_id)
            assert job_id in expected_privileged_guards, (
                f"Unexpected job {job_id!r} requests write permissions"
            )
            assert _extract_job_if_condition(block) == expected_privileged_guards[job_id], (
                f"Job {job_id!r} requests write permissions without the exact canonical publish guard"
            )
            assert "timeout-minutes:" in block, (
                f"Privileged job {job_id!r} must set timeout-minutes"
            )
            assert "\n    environment: release\n" in block, (
                f"Privileged job {job_id!r} must run in the protected `release` environment"
            )

    assert set(privileged_jobs) == set(expected_privileged_guards)

    # Job 1: build-and-verify must be strictly read-only, check main ancestry, verify all 3 languages,
    # run 3-way conformance/interop/diff_fuzz, freeze manifest, and extract notes.
    build_job = jobs["build-and-verify"]
    assert not _WRITE_PERMISSION_RE.search(build_job)
    assert "timeout-minutes:" in build_job
    assert "persist-credentials: false" in build_job
    assert "fetch-depth: 0" in build_job
    assert re.search(r'^ +git merge-base --is-ancestor "\$GITHUB_SHA" FETCH_HEAD$', build_job, re.M)
    assert "Refusing publish=true on non-tag ref" in build_job
    assert "require-checksums: true" in build_job
    assert "enable-cache: false" in build_job
    assert "devtools/lint.py --check" in build_job
    assert "devtools/check_rust_cross_lint.py --strict" in build_job
    assert "devtools/generate_vectors.py --check" in build_job
    assert "devtools/check_spec_coverage.py" in build_job
    assert "devtools/check_test_mapping.py\n" in build_job
    assert _RUN_ALL_TEST_SUITES in build_job
    assert "          uv run --project python --locked pytest conformance/tests\n" in build_job
    assert "conformance/diff_fuzz.py" in build_job
    assert "devtools/verify_package.py --dist-dir release-dist/python" in build_job
    assert "devtools/verify_rust_package.py --out-dir release-dist/rust" in build_job
    assert "cargo semver-checks --manifest-path rust/Cargo.toml" in build_job
    assert "devtools/verify_ts_package.py --pack-dir release-dist/typescript" in build_job
    assert "conformance/run_packaged_suite.py" in build_job
    ci_text = (WORKFLOWS_DIR / "ci.yml").read_text(encoding="utf-8")
    linux = re.search(r"os: ubuntu-latest\n +capabilities: (\S+)", ci_text)
    assert linux and f"--require-capabilities {linux[1]}\n" in build_job
    assert '--driver "python=$py_driver"' in build_job
    assert '--driver "rust=$rs_driver"' in build_job
    assert '--driver "typescript=$ts_driver"' in build_job
    assert "--build-python-wheel" not in build_job, (
        "release.yml must test the exact built artifacts in release-dist/ rather than rebuilding"
    )
    assert "devtools/verify_release_plan.py" in build_job
    assert "--artifacts-dir release-dist" in build_job
    assert "--write-manifest release-dist/release-manifest.json" in build_job
    assert "--check-main-ancestry" in build_job
    assert "--extract-notes" in build_job
    assert "commit-sha: ${{ github.sha }}" in build_job
    assert "artifact-id:" in build_job
    assert "version:" in build_job
    assert "manifest-sha256:" in build_job

    # Job 2: verify-network-fs caller must be strictly read-only.
    netfs_caller = jobs["verify-network-fs"]
    assert not _WRITE_PERMISSION_RE.search(netfs_caller)
    assert "uses: ./.github/workflows/verify-network-fs.yml" in netfs_caller

    # Checkout-free publish jobs: publish-pypi, publish-npm, github-release.
    publish_pypi = jobs["publish-pypi"]
    assert {"build-and-verify", "verify-network-fs"} <= _extract_job_needs(publish_pypi)
    assert "actions/checkout@" not in publish_pypi, "publish-pypi must remain checkout-free"
    assert 'UV_NO_CONFIG: "1"' in publish_pypi
    assert "require-checksums: true" in publish_pypi
    assert "enable-cache: false" in publish_pypi
    assert "-name '*.whl'" in publish_pypi and "-name '*.tar.gz'" in publish_pypi

    publish_npm = jobs["publish-npm"]
    assert {"build-and-verify", "verify-network-fs"} <= _extract_job_needs(publish_npm)
    assert "actions/checkout@" not in publish_npm, "publish-npm must remain checkout-free"
    assert not re.search(r"^\s+registry-url:", publish_npm, re.MULTILINE), (
        "publish-npm must not configure registry-url in setup-node (conflicts with OIDC)"
    )
    assert "-name '*.tgz'" in publish_npm

    # publish-crates checks out the exact verified commit SHA from build-and-verify.
    publish_crates = jobs["publish-crates"]
    assert {"build-and-verify", "verify-network-fs"} <= _extract_job_needs(publish_crates)
    assert "ref: ${{ needs.build-and-verify.outputs.commit-sha }}" in publish_crates
    assert "persist-credentials: false" in publish_crates
    assert "devtools/verify_release_plan.py" in publish_crates
    assert '--expect-commit "$EXPECTED_COMMIT_SHA"' in publish_crates
    assert '--expect-version "$EXPECTED_VERSION"' in publish_crates
    assert "--manifest-only" in publish_crates
    assert "-name '*.crate'" in publish_crates
    # Cargo uploads what it packages itself, so the job first proves that it gets the verified
    # bytes. That happens before any step can read a registry token, and with `--no-verify`
    # everywhere no dependency code is compiled in the job.
    before_token = publish_crates[: publish_crates.index("CARGO_REGISTRY_TOKEN")]
    assert _PACKAGE_AND_COMPARE in before_token
    # A rehearsal has no publish jobs, so the build job makes the same comparison.
    before_upload = build_job[: build_job.index("actions/upload-artifact@")]
    assert _PACKAGE_AND_COMPARE in before_upload

    # github-release is checkout-free, depends on build-and-verify, verify-network-fs, and all 3 channels.
    release_job = jobs["github-release"]
    assert {
        "build-and-verify",
        "verify-network-fs",
        "publish-pypi",
        "publish-npm",
        "publish-crates",
    } <= _extract_job_needs(release_job)
    assert "actions/checkout@" not in release_job, "github-release must remain checkout-free"
    assert "body_path: release-dist/release-notes.md" in release_job
    assert "release-dist/release-manifest.json" in release_job
    assert "-name '*.whl'" in release_job and "-name '*.tar.gz'" in release_job
    assert "-name '*.crate'" in release_job and "-name '*.tgz'" in release_job

    # Every downstream artifact consumer verifies artifact-id and manifest SHA-256.
    for consumer in (publish_pypi, publish_npm, publish_crates, release_job):
        assert 'test -n "$ARTIFACT_ID"' in consumer
        assert 'test -n "$EXPECTED_MANIFEST_SHA256"' in consumer
        assert "artifact-ids: ${{ needs.build-and-verify.outputs.artifact-id }}\n" in consumer
        assert _MANIFEST_HASH_CHECK_RE.search(consumer)
    # The jobs without a checkout compare each file with the manifest themselves. publish-crates
    # leaves that to devtools/verify_release_plan.py.
    for consumer in (publish_pypi, publish_npm, release_job):
        assert _FILE_HASH_CHECK_RE.search(consumer)

    publish_re = re.compile(r'^ *(.*\b(?:uv|p?npm|cargo)(?: |", ")publish\b.*)$', re.MULTILINE)
    assert publish_re.findall(text) == _PUBLISH_COMMANDS

    # Every job referencing needs.<dep>.outputs.* must declare <dep> as a direct dependency.
    for job_id, block in jobs.items():
        direct_needs = _extract_job_needs(block)
        for dep in re.findall(r"needs\.([A-Za-z0-9_-]+)\.outputs\.", block):
            assert dep in direct_needs, (
                f"Job {job_id!r} reads outputs from {dep!r}, which is not in its direct needs "
                f"{sorted(direct_needs)}"
            )


def test_release_workflow_guards_every_privileged_job_and_checks_main_ancestry():
    assert not LEGACY_PUBLISH_WORKFLOW_PATH.exists()
    _check_release_workflow(RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("git merge-base --is-ancestor", "# git merge-base --is-ancestor"),
        (
            "- name: Verify Python distributions against frozen artifact manifest\n",
            "- name: Verify Python distributions against frozen artifact manifest\n"
            "        if: false\n",
        ),
        (
            "- name: Verify npm tarball against frozen artifact manifest\n",
            "- if: ${{ false }}\n"
            "        name: Verify npm tarball against frozen artifact manifest\n",
        ),
        ("    environment: release\n", "    # environment: release\n"),
        ("    environment: release\n", ""),
        ("    runs-on: ubuntu-", "    runs-on: ubuntu-latest # "),
        ('node-version: "24.', 'node-version: "24" # '),
        ("cargo package --manifest-path", "true --manifest-path"),
        ('          cmp "rust/target', '          # cmp "rust/target'),
        ('"--locked", "--no-verify"', '"--locked"'),
        ("cache-mode: none", "# cache-mode: none"),
        ("linux_hidepid_two_uid,", ""),
        (
            "- name: Package the crate and compare it with the verified archive\n",
            "- name: Package the crate and compare it with the verified archive\n"
            "        continue-on-error: true\n",
        ),
        (
            "- name: Verify Python distributions against frozen artifact manifest\n",
            "- name: Verify Python distributions against frozen artifact manifest\n"
            "        if: ${{ 1 == 2 }}\n",
        ),
        ('"${extra_args[@]}" release-dist/typescript/*.tgz', '"${extra_args[@]}" other/*.tgz'),
        ("          npm publish --provenance", "          echo npm publish --provenance"),
        ("        run: uv publish", "        run: echo uv publish"),
        (
            "            cargo publish --manifest-path",
            "            echo cargo publish --manifest-path",
        ),
        (
            "--locked --no-verify\n          else",
            "--locked --no-verify --allow-dirty\n          else",
        ),
        ('"--no-verify"],', '"--no-verify", "--allow-dirty"],'),
        ("artifact-ids: ${{ needs.build-and-verify.outputs.artifact-id }}", "name: release-dist"),
        ("  workflow_dispatch:\n", "  pull_request_target:\n  workflow_dispatch:\n"),
        ('"$GITHUB_SHA" FETCH_HEAD', '"$GITHUB_SHA" FETCH_HEAD || true'),
        ("git merge-base --is-ancestor", "echo git merge-base --is-ancestor"),
        (
            "- name: Run unit and integration test suites across all 3 languages\n",
            "- name: Run unit and integration test suites across all 3 languages\n"
            "        continue-on-error: true\n",
        ),
        (
            "      - name: Run unit and integration test suites across all 3 languages\n"
            f"        env:{_RUN_ALL_TEST_SUITES}",
            "",
        ),
        ("          cargo test --manifest-path", "          echo cargo test --manifest-path"),
        ('          XFLOCK_REQUIRE_NAMESPACE_TESTS: "1"\n', ""),
        ("          uv run --project python --locked pytest conformance/tests\n", ""),
        ("permissions: {}\n", "permissions: {}\n\ndefaults:\n  run:\n    shell: bash {0}\n"),
    ],
)
def test_release_workflow_check_detects_a_disabled_protection(old: str, new: str):
    text = RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")
    assert old in text
    with pytest.raises((AssertionError, ValueError)):
        _check_release_workflow(text.replace(old, new, 1))


def _assert_edit_of_job_is_noticed(job_id: str, old: str, new: str) -> None:
    text = RELEASE_WORKFLOW_PATH.read_text(encoding="utf-8")
    block = _parse_workflow_jobs(text)[job_id]
    assert old in block
    with pytest.raises((AssertionError, ValueError)):
        _check_release_workflow(text.replace(block, block.replace(old, new, 1), 1))


@pytest.mark.parametrize(
    "job_id", ["publish-pypi", "publish-npm", "publish-crates", "github-release"]
)
@pytest.mark.parametrize(
    ("old", "new"),
    [
        ('" | sha256sum -c -\n', '"\n'),
        ("          set -euo pipefail\n", "          set -uo pipefail\n          set +e\n"),
        ("      - name: Verify ", "      - continue-on-error: true\n        name: Verify "),
        ("artifact-ids: ${{ needs.build-and-verify.outputs.artifact-id }}", "name: release-dist"),
        (
            "        run: |\n          set -euo pipefail\n",
            "        shell: bash {0}\n        run: |\n          set -uo pipefail\n",
        ),
    ],
)
def test_release_workflow_check_covers_every_job_that_can_write(job_id: str, old: str, new: str):
    _assert_edit_of_job_is_noticed(job_id, old, new)


@pytest.mark.parametrize("job_id", ["publish-pypi", "publish-npm", "github-release"])
@pytest.mark.parametrize("new", ["# assert hashlib.", "assert True or hashlib."])
def test_release_workflow_check_requires_the_hash_of_every_file(job_id: str, new: str):
    _assert_edit_of_job_is_noticed(job_id, "assert hashlib.", new)


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("    runs-on: ubuntu-26.04", "    runs-on: ubuntu-24.04"),
        ("    runs-on: windows-2025", "    runs-on: windows-latest"),
        ('node-version: "24.24.0"', 'node-version: "24"'),
    ],
)
def test_the_network_checks_must_use_the_image_and_node_version_of_a_release(old: str, new: str):
    text = VERIFY_NETWORK_FS_WORKFLOW_PATH.read_text(encoding="utf-8")
    assert old in text
    with pytest.raises(AssertionError, match="release must|must run on one"):
        _check_one_image_and_node_version(text.replace(old, new, 1))


def test_workflows_and_makefile_keep_uv_toml_single_source_of_truth_and_aligned_build():
    for workflow_path in (CI_WORKFLOW_PATH, RELEASE_WORKFLOW_PATH, VERIFY_NETWORK_FS_WORKFLOW_PATH):
        text = workflow_path.read_text(encoding="utf-8")
        assert "UV_EXCLUDE_NEWER" not in text, (
            f"{workflow_path.name} should rely on python/uv.toml instead of setting UV_EXCLUDE_NEWER"
        )
        assert "UV_CONFIG_FILE: ${{ github.workspace }}/python/uv.toml" in text
        assert "require-checksums: true" in text
        if workflow_path != VERIFY_NETWORK_FS_WORKFLOW_PATH:
            assert "uv build --clear --no-build-isolation --offline --python" in text

    netfs_text = VERIFY_NETWORK_FS_WORKFLOW_PATH.read_text(encoding="utf-8")
    assert not _WRITE_PERMISSION_RE.search(netfs_text), (
        "verify-network-fs.yml must remain strictly read-only"
    )
    assert "cache-mode: none" in netfs_text
    assert "publish.yml" not in netfs_text, (
        "verify-network-fs.yml should reference release.yml instead of legacy publish.yml"
    )
    for required_path in (
        '"python/src/xflock/**"',
        '"rust/src/**"',
        '"typescript/src/**"',
        '"conformance/**"\n      - "!conformance/test-mapping/**"',
        '"devtools/netfs/**"',
    ):
        assert required_path in netfs_text, (
            f"verify-network-fs.yml pull_request.paths missing {required_path}"
        )

    netfs_jobs = _parse_workflow_jobs(netfs_text)
    assert set(netfs_jobs) == {
        "nfs-loopback",
        "smb-loopback",
        "smb-windows-loopback",
        "disk-formats",
        "multi-host",
    }
    for job_id, block in netfs_jobs.items():
        assert "timeout-minutes:" in block, f"{job_id!r} must declare timeout-minutes"
        assert "persist-credentials: false" in block, (
            f"{job_id!r} must checkout with persist-credentials: false"
        )
    for loopback_job_id, expected_cmd in (
        ("nfs-loopback", "devtools/netfs/loopback.sh nfs"),
        ("smb-loopback", "devtools/netfs/loopback.sh smb"),
        ("smb-windows-loopback", "devtools/netfs/smb_windows.ps1"),
        ("disk-formats", "devtools/netfs/loopback.sh disks"),
    ):
        block = netfs_jobs[loopback_job_id]
        assert expected_cmd in block
        assert "XFLOCK_IMPL: mixed" in block, (
            f"{loopback_job_id!r} must exercise 3-language XFLOCK_IMPL: mixed loopback tests"
        )
        assert "cargo fetch --manifest-path rust/Cargo.toml --locked" in block
        assert "pnpm install --frozen-lockfile" in block

    makefile_text = MAKEFILE_PATH.read_text(encoding="utf-8")
    assert re.search(r"^unexport UV_EXCLUDE_NEWER\s*$", makefile_text, re.MULTILINE)
    assert not re.search(r"^export UV_EXCLUDE_NEWER\b", makefile_text, re.MULTILINE)
    assert "uv lock --project $(PYTHON_DIR) --check" in makefile_text
    assert "uv build --clear --no-build-isolation --offline --python" in makefile_text
    assert "--locked --no-sync" not in makefile_text
    assert "--no-sync --locked" not in makefile_text

    # Windows SMB loopback harness safety guards (A1 & A11).
    win_smb = (REPO_ROOT / "devtools" / "netfs" / "smb_windows.ps1").read_text(encoding="utf-8")
    assert '$MarkerFileName = ".xflock-smb-test-share"' in win_smb
    assert "Test-Path -LiteralPath $MarkerPath -PathType Leaf" in win_smb
    assert '$_.Path -ieq $ShareDir -or $_.Path -ilike "$sharePrefix*"' in win_smb
    assert "$existing.Path -ine $ShareDir" in win_smb
    assert "Refusing to overwrite pre-existing SMB share" in win_smb
    assert "Refusing to overwrite pre-existing directory" in win_smb
    assert "New-Item -ItemType Directory -Path $ShareDir -Force" not in win_smb
    assert "Smb-Down -OnlyCreated" in win_smb
    assert 'foreach ($expectedServer in @("127.0.0.1", "localhost"))' in win_smb
    assert '$_.Dialect -eq "3.1.1"' in win_smb
    # Smb-Up must never invoke Smb-Down directly.
    smb_up_match = re.search(r"function Smb-Up \{(.*?)\n\}", win_smb, re.DOTALL)
    assert smb_up_match is not None
    assert "Smb-Down" not in smb_up_match.group(1)
    # Smb-Down must verify share path and marker ownership BEFORE closing open SMB handles.
    smb_down_match = re.search(r"function Smb-Down \{(.*?)\n\}", win_smb, re.DOTALL)
    assert smb_down_match is not None
    smb_down_body = smb_down_match.group(1)
    close_idx = smb_down_body.index("Close-SmbOpenFile")
    assert smb_down_body.index("$existing.Path -ine $ShareDir") < close_idx
    assert smb_down_body.index("Test-Path -LiteralPath $MarkerPath -PathType Leaf") < close_idx


@pytest.mark.parametrize("readme_path", [README_PATH, PYTHON_README_PATH])
def test_readme_python_blocks_execute_cleanly_in_isolation(
    readme_path: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    readme_text = readme_path.read_text(encoding="utf-8")
    blocks = _extract_python_blocks(readme_text, str(readme_path.relative_to(REPO_ROOT)))
    assert len(blocks) >= 1, f"Expected at least 1 ```python block in {readme_path.name}"

    for idx, (line_no, code) in enumerate(blocks):
        block_dir = tmp_path / f"{readme_path.stem}_block_{idx}"
        block_dir.mkdir()
        monkeypatch.chdir(block_dir)
        namespace: dict[str, Any] = {}
        exec(compile(code, f"{readme_path.name}:{line_no}", "exec"), namespace)
