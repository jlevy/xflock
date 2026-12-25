import ast
import contextlib
import gzip
import importlib.util
import io
import json
import os
import subprocess
import sys
import tarfile
import zipfile
from collections.abc import Generator
from pathlib import Path
from typing import Any

import pytest
from packaging.version import Version as PyPiVersion

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
SCRIPT_PATH = REPO_ROOT / "devtools" / "verify_release_plan.py"
_SPEC = importlib.util.spec_from_file_location("verify_release_plan", SCRIPT_PATH)
assert _SPEC is not None and _SPEC.loader is not None
vrp: Any = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = vrp
_SPEC.loader.exec_module(vrp)


def _write_minimal_repo(
    root: Path,
    *,
    version: str = "0.1.0",
    ts_version: str | None = None,
    ts_index_version: str | None = None,
    rust_version: str | None = None,
    pyproject_toml: str | None = None,
    changelog: str | None = None,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "VERSION").write_text(f"{version}\n", encoding="utf-8")

    ts_dir = root / "typescript"
    ts_dir.mkdir(parents=True, exist_ok=True)
    (ts_dir / "package.json").write_text(
        json.dumps({"name": "xflock", "version": version if ts_version is None else ts_version})
        + "\n",
        encoding="utf-8",
    )
    if ts_index_version is not None:
        src_dir = ts_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "index.ts").write_text(
            f'export const VERSION = "{ts_index_version}";\n',
            encoding="utf-8",
        )

    if rust_version is not None:
        rust_dir = root / "rust"
        rust_dir.mkdir(parents=True, exist_ok=True)
        (rust_dir / "Cargo.toml").write_text(
            f'[package]\nname = "xflock"\nversion = "{rust_version}"\nedition = "2024"\n',
            encoding="utf-8",
        )

    if pyproject_toml is not None:
        py_dir = root / "python"
        py_dir.mkdir(parents=True, exist_ok=True)
        (py_dir / "pyproject.toml").write_text(pyproject_toml, encoding="utf-8")

    if changelog is None:
        changelog = (
            "# Changelog\n\n"
            "## [Unreleased]\n\n"
            f"## [{version}]\n\n"
            "### Features\n\n"
            "- **Initial release**: Multi-language `xflock/v1.0` support.\n\n"
            "<!-- This document follows common-doc-guidelines.md.\n"
            "See github.com/jlevy/practical-prose and review guidelines before editing.\n"
            "-->\n"
        )
    (root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    return root


@contextlib.contextmanager
def _open_deterministic_targz(path: Path) -> Generator[tarfile.TarFile, None, None]:
    """Write a deterministic `.tar.gz` with fixed gzip header mtime=0 across clock ticks."""
    with (
        path.open("wb") as raw_fh,
        gzip.GzipFile(filename="", mode="wb", fileobj=raw_fh, mtime=0) as gz_fh,
        tarfile.open(fileobj=gz_fh, mode="w") as tf,
    ):
        yield tf


def _add_tar_bytes(tf: tarfile.TarFile, arcname: str, data: bytes) -> None:
    info = tarfile.TarInfo(name=arcname)
    info.size = len(data)
    info.mtime = 0
    tf.addfile(info, io.BytesIO(data))


def _make_wheel(
    dest_dir: Path,
    *,
    pkg_name: str = "xflock",
    filename_version: str = "0.1.0",
    metadata_version: str | None = None,
    payload: str = "# xflock\n",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ver = filename_version if metadata_version is None else metadata_version
    whl_path = dest_dir / f"{pkg_name}-{filename_version}-py3-none-any.whl"
    with zipfile.ZipFile(whl_path, "w") as zf:
        zf.writestr(f"{pkg_name}/__init__.py", payload)
        zf.writestr(
            f"{pkg_name}-{ver}.dist-info/METADATA",
            f"Metadata-Version: 2.3\nName: {pkg_name}\nVersion: {ver}\n",
        )
    return whl_path


def _make_sdist(
    dest_dir: Path,
    *,
    pkg_name: str = "xflock",
    root_version: str = "0.1.0",
    metadata_version: str | None = None,
    payload: bytes = b"# xflock\n",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ver = root_version if metadata_version is None else metadata_version
    sdist_path = dest_dir / f"{pkg_name}-{root_version}.tar.gz"
    root = f"{pkg_name}-{root_version}"
    with _open_deterministic_targz(sdist_path) as tf:
        _add_tar_bytes(
            tf,
            f"{root}/PKG-INFO",
            f"Metadata-Version: 2.3\nName: {pkg_name}\nVersion: {ver}\n".encode(),
        )
        _add_tar_bytes(tf, f"{root}/src/{pkg_name}/__init__.py", payload)
    return sdist_path


def _make_npm_tarball(
    dest_dir: Path,
    *,
    pkg_name: str = "xflock",
    filename_version: str = "0.1.0",
    pkg_version: str | None = None,
    readme: bytes = b"# xflock\n",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ver = filename_version if pkg_version is None else pkg_version
    tgz_path = dest_dir / f"{pkg_name}-{filename_version}.tgz"
    pkg_json = json.dumps({"name": pkg_name, "version": ver}).encode("utf-8")
    with _open_deterministic_targz(tgz_path) as tf:
        _add_tar_bytes(tf, "package/package.json", pkg_json)
        _add_tar_bytes(tf, "package/README.md", readme)
    return tgz_path


def _make_rust_crate(
    dest_dir: Path,
    *,
    crate_name: str = "xflock",
    root_version: str = "0.1.0",
    cargo_version: str | None = None,
    lib_rs: bytes = b"//! xflock\n",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ver = root_version if cargo_version is None else cargo_version
    crate_path = dest_dir / f"{crate_name}-{root_version}.crate"
    root = f"{crate_name}-{root_version}"
    cargo_toml = f'[package]\nname = "{crate_name}"\nversion = "{ver}"\nedition = "2024"\n'.encode()
    with _open_deterministic_targz(crate_path) as tf:
        _add_tar_bytes(tf, f"{root}/Cargo.toml", cargo_toml)
        _add_tar_bytes(tf, f"{root}/src/lib.rs", lib_rs)
    return crate_path


def _make_all_artifacts(dest_dir: Path, *, semver: str = "0.1.0", pep440: str = "0.1.0") -> None:
    _make_wheel(dest_dir, filename_version=pep440, metadata_version=pep440)
    _make_sdist(dest_dir, root_version=pep440, metadata_version=pep440)
    _make_npm_tarball(dest_dir, filename_version=semver, pkg_version=semver)
    _make_rust_crate(dest_dir, root_version=semver, cargo_version=semver)


def test_verify_release_plan_script_uses_stdlib_only():
    tree = ast.parse(SCRIPT_PATH.read_text(encoding="utf-8"), filename=str(SCRIPT_PATH))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module.split(".")[0])

    non_stdlib = sorted(imported - sys.stdlib_module_names)
    assert non_stdlib == [], f"verify_release_plan.py imported non-stdlib modules: {non_stdlib}"


def test_live_repository_release_plan_and_changelog_conventions(
    capsys: pytest.CaptureFixture[str],
):
    result = vrp.verify_release_plan(
        REPO_ROOT,
        expect_tag="v0.1.0",
        extract_notes_version="0.1.0",
    )
    assert result.version == "0.1.0"
    assert result.expected_tag == "v0.1.0"
    assert "VERSION" in result.checked_targets
    assert "typescript/package.json" in result.checked_targets
    assert "typescript/src/index.ts" in result.checked_targets
    assert "python/pyproject.toml" in result.checked_targets
    assert "CHANGELOG.md" in result.checked_targets

    changelog_raw = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [Unreleased]" in changelog_raw
    assert "## [0.1.0]" in changelog_raw
    assert "strif" not in changelog_raw.lower()
    assert "<!-- This document follows common-doc-guidelines.md." in changelog_raw
    assert "common-doc-guidelines.md" not in result.changelog_notes

    rc = vrp.main(["--expect-tag", "v0.1.0", "--extract-notes", "0.1.0"])
    assert rc == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert captured.out.strip() == result.changelog_notes
    assert "Verified release plan:" not in captured.out
    assert "common-doc-guidelines.md" not in captured.out


@pytest.mark.parametrize(
    ("semver", "expected_pep440"),
    [
        ("0.1.0", "0.1.0"),
        ("1.2.3", "1.2.3"),
        ("0.1.0-alpha.1", "0.1.0a1"),
        ("0.1.0-beta.2", "0.1.0b2"),
        ("0.1.0-rc.0", "0.1.0rc0"),
        ("0.1.0-rc.1", "0.1.0rc1"),
    ],
)
def test_valid_semver_and_pep440_conversion(semver: str, expected_pep440: str):
    assert vrp.validate_semver(semver) == semver
    assert vrp.semver_to_pep440(semver) == expected_pep440


@pytest.mark.parametrize(
    "bad_version",
    [
        "",
        "v0.1.0",
        "0.1",
        "01.0.0",
        "0.01.0",
        "0.1.0+build.1",
        "0.1.0-",
        "0.1.0-rc..1",
        "0.1.0 ",
        " 0.1.0",
        "0.1.0\n",
        "0.1.0-rc.\u0661",
        # Valid SemVer that PEP 440 would fold together (all of these would be 0.1.0rc1) or
        # sort differently (npm puts dev after beta, PyPI puts it before alpha).
        "0.1.0-rc1",
        "0.1.0-c.1",
        "0.1.0-pre.1",
        "0.1.0-preview.1",
        "0.1.0-dev.1",
        "0.1.0-rc",
        "0.1.0-rc.01",
        "0.1.0-rc.1.2",
        "0.1.0-canary.1",
    ],
)
def test_validate_semver_rejects_versions_outside_the_release_grammar(
    bad_version: str, tmp_path: Path
):
    with pytest.raises(vrp.ReleasePlanError):
        vrp.validate_semver(bad_version)

    version_file = tmp_path / "VERSION"
    version_file.write_text(f"{bad_version}\n", encoding="utf-8")
    with pytest.raises(vrp.ReleasePlanError):
        vrp.read_version_file(version_file)


def _semver_precedence(version: str) -> tuple[Any, ...]:
    """Precedence key of SemVer 2.0.0 section 11, as npm and crates.io apply it."""
    base, _, prerelease = version.partition("-")
    core = tuple(int(part) for part in base.split("."))
    if not prerelease:
        return (*core, 1)
    # A numeric identifier sorts below a text one.
    return (
        *core,
        0,
        tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in prerelease.split(".")),
    )


def test_releases_sort_the_same_on_all_three_registries():
    ascending = [
        "0.1.0-alpha.1",
        "0.1.0-alpha.2",
        "0.1.0-alpha.10",
        "0.1.0-beta.1",
        "0.1.0-rc.0",
        "0.1.0-rc.1",
        "0.1.0",
        "0.1.1-alpha.0",
        "0.1.1",
    ]
    pep440 = [vrp.semver_to_pep440(v) for v in ascending]
    assert sorted(reversed(ascending), key=_semver_precedence) == ascending
    assert sorted(reversed(pep440), key=PyPiVersion) == pep440
    assert len(set(pep440)) == len(ascending)


def test_read_version_file_rejects_missing_empty_multiline_and_padded(tmp_path: Path):
    with pytest.raises(vrp.ReleasePlanError, match="Missing root VERSION"):
        vrp.read_version_file(tmp_path / "VERSION")

    version_file = tmp_path / "VERSION"
    for bad_content in ("", "0.1.0\n0.2.0\n", " 0.1.0\n", "0.1.0 \n", "v0.1.0\n"):
        version_file.write_text(bad_content, encoding="utf-8")
        with pytest.raises(vrp.ReleasePlanError):
            vrp.read_version_file(version_file)


def test_tag_mismatch_and_extract_notes_mismatch_fail(tmp_path: Path):
    repo = _write_minimal_repo(tmp_path / "repo", version="0.1.0")

    for bad_tag in ("v0.1.1", "0.1.0", "refs/tags/v0.1.0", "V0.1.0"):
        with pytest.raises(vrp.ReleasePlanError, match="Release tag mismatch"):
            vrp.verify_release_plan(repo, expect_tag=bad_tag)

    with pytest.raises(vrp.ReleasePlanError, match="--extract-notes version"):
        vrp.verify_release_plan(repo, extract_notes_version="0.2.0")


def test_typescript_package_and_index_drift_fail(tmp_path: Path):
    repo_pkg_drift = _write_minimal_repo(
        tmp_path / "pkg_drift", version="0.1.0", ts_version="0.1.1"
    )
    with pytest.raises(vrp.ReleasePlanError, match=r"typescript/package\.json version drift"):
        vrp.verify_release_plan(repo_pkg_drift)

    repo_index_drift = _write_minimal_repo(
        tmp_path / "index_drift",
        version="0.1.0",
        ts_version="0.1.0",
        ts_index_version="0.0.9",
    )
    with pytest.raises(vrp.ReleasePlanError, match=r"typescript/src/index\.ts VERSION drift"):
        vrp.verify_release_plan(repo_index_drift)

    repo_missing_pkg = _write_minimal_repo(tmp_path / "missing_pkg", version="0.1.0")
    (repo_missing_pkg / "typescript" / "package.json").unlink()
    with pytest.raises(vrp.ReleasePlanError, match="Missing TypeScript package manifest"):
        vrp.verify_release_plan(repo_missing_pkg)


def test_rust_cargo_toml_optional_required_drift_and_workspace_inheritance(tmp_path: Path):
    repo_no_rust = _write_minimal_repo(tmp_path / "no_rust", version="0.1.0")
    res_optional = vrp.verify_release_plan(repo_no_rust, require_rust=False)
    assert "rust/Cargo.toml" not in res_optional.checked_targets

    with pytest.raises(vrp.ReleasePlanError, match="Missing required Rust manifest"):
        vrp.verify_release_plan(repo_no_rust, require_rust=True)

    repo_rust_ok = _write_minimal_repo(tmp_path / "rust_ok", version="0.1.0", rust_version="0.1.0")
    res_rust = vrp.verify_release_plan(repo_rust_ok, require_rust=True)
    assert "rust/Cargo.toml" in res_rust.checked_targets

    repo_rust_drift = _write_minimal_repo(
        tmp_path / "rust_drift", version="0.1.0", rust_version="0.2.0"
    )
    with pytest.raises(vrp.ReleasePlanError, match=r"rust/Cargo\.toml version drift"):
        vrp.verify_release_plan(repo_rust_drift)

    repo_rust_ws = _write_minimal_repo(tmp_path / "rust_ws", version="0.1.0")
    rust_dir = repo_rust_ws / "rust"
    rust_dir.mkdir()
    (rust_dir / "Cargo.toml").write_text(
        '[workspace.package]\nversion = "0.1.0"\n\n'
        '[package]\nname = "xflock"\nversion.workspace = true\n',
        encoding="utf-8",
    )
    res_ws = vrp.verify_release_plan(repo_rust_ws, require_rust=True)
    assert "rust/Cargo.toml" in res_ws.checked_targets


def test_python_pyproject_static_and_dynamic_checks(tmp_path: Path):
    repo_dyn = _write_minimal_repo(
        tmp_path / "dyn",
        version="0.1.0",
        pyproject_toml='[project]\nname = "xflock"\ndynamic = ["version"]\n',
    )
    assert "python/pyproject.toml" in vrp.verify_release_plan(repo_dyn).checked_targets

    repo_static_drift = _write_minimal_repo(
        tmp_path / "static_drift",
        version="0.1.0",
        pyproject_toml='[project]\nname = "xflock"\nversion = "0.0.1"\n',
    )
    with pytest.raises(vrp.ReleasePlanError, match=r"python/pyproject\.toml version drift"):
        vrp.verify_release_plan(repo_static_drift)

    repo_missing_ver = _write_minimal_repo(
        tmp_path / "missing_ver",
        version="0.1.0",
        pyproject_toml='[project]\nname = "xflock"\n',
    )
    with pytest.raises(vrp.ReleasePlanError, match="must declare static"):
        vrp.verify_release_plan(repo_missing_ver)


def test_changelog_extraction_and_error_modes(tmp_path: Path):
    multi_changelog = (
        "# Changelog\n\n"
        "## [Unreleased]\n\n"
        "## [0.2.0] - 2026-12-30\n\n"
        "### Features\n\n"
        "- **Second release**: Added feature B.\n\n"
        "```markdown\n"
        "## [0.1.0]\n"
        "Example heading inside fenced code block.\n"
        "```\n\n"
        "## [0.1.0]\n\n"
        "### Features\n\n"
        "- **First release**: Initial `xflock/v1.0`.\n\n"
        "<!-- This document follows common-doc-guidelines.md.\n"
        "See github.com/jlevy/practical-prose and review guidelines before editing.\n"
        "-->\n"
    )
    notes_020 = vrp.extract_changelog_notes(multi_changelog, "0.2.0")
    assert "Added feature B." in notes_020
    assert "Example heading inside fenced code block." in notes_020
    assert "First release" not in notes_020

    notes_010 = vrp.extract_changelog_notes(multi_changelog, "0.1.0")
    assert notes_010 == "### Features\n\n- **First release**: Initial `xflock/v1.0`."

    with pytest.raises(vrp.ReleasePlanError, match="missing release section"):
        vrp.extract_changelog_notes(multi_changelog, "0.3.0")

    dup_changelog = "## [0.1.0]\n\n- One\n\n## [0.1.0]\n\n- Two\n"
    with pytest.raises(vrp.ReleasePlanError, match="duplicate"):
        vrp.extract_changelog_notes(dup_changelog, "0.1.0")

    for empty_body in (
        "## [0.1.0]\n\n## [0.0.1]\n\n- Old\n",
        "## [0.1.0]\n\n<!-- comment only -->\n",
        "## [0.1.0]\n\n### Features\n\n",
    ):
        with pytest.raises(vrp.ReleasePlanError, match="empty release notes"):
            vrp.extract_changelog_notes(empty_body, "0.1.0")

    repo_no_changelog = _write_minimal_repo(tmp_path / "no_changelog", version="0.1.0")
    (repo_no_changelog / "CHANGELOG.md").unlink()
    with pytest.raises(vrp.ReleasePlanError, match="Missing CHANGELOG.md"):
        vrp.verify_release_plan(repo_no_changelog)


def test_check_main_ancestry_against_real_git_repo(tmp_path: Path):
    env = {
        k: v
        for k, v in os.environ.items()
        if k
        not in {
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_COMMON_DIR",
            "GIT_INDEX_FILE",
            "GIT_OBJECT_DIRECTORY",
            "GIT_ALTERNATE_OBJECT_DIRECTORIES",
        }
    }
    env["GIT_AUTHOR_NAME"] = "Test"
    env["GIT_AUTHOR_EMAIL"] = "test@example.com"
    env["GIT_COMMITTER_NAME"] = "Test"
    env["GIT_COMMITTER_EMAIL"] = "test@example.com"

    def _git(cwd: Path, *args: str) -> str:
        proc = subprocess.run(
            ["git", *args],
            cwd=cwd,
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        return proc.stdout.strip()

    bare_origin = tmp_path / "origin.git"
    bare_origin.mkdir()
    _git(bare_origin, "init", "--bare", "-b", "main")

    repo = _write_minimal_repo(tmp_path / "work", version="0.1.0")
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", str(bare_origin))
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial release files")
    main_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "push", "origin", "main")
    _git(repo, "fetch", "origin", "main")

    ok = vrp.verify_release_plan(repo, expect_tag="v0.1.0", check_main_ancestry=True)
    assert ok.source_commit == main_sha

    _git(repo, "checkout", "-b", "unmerged-branch")
    (repo / "extra.txt").write_text("unmerged\n", encoding="utf-8")
    _git(repo, "add", "extra.txt")
    _git(repo, "commit", "-m", "unmerged commit")

    with pytest.raises(vrp.ReleasePlanError, match="not an ancestor"):
        vrp.verify_release_plan(repo, expect_tag="v0.1.0", check_main_ancestry=True)


def test_artifacts_validation_across_all_four_formats_and_prerelease(tmp_path: Path):
    repo = _write_minimal_repo(
        tmp_path / "repo_pre", version="0.1.0-rc.1", rust_version="0.1.0-rc.1"
    )
    dist_dir = tmp_path / "dist_pre"
    _make_wheel(dist_dir / "python", filename_version="0.1.0rc1", metadata_version="0.1.0rc1")
    _make_sdist(dist_dir / "python", root_version="0.1.0rc1", metadata_version="0.1.0rc1")
    _make_npm_tarball(dist_dir / "npm", filename_version="0.1.0-rc.1", pkg_version="0.1.0-rc.1")
    _make_rust_crate(dist_dir / "rust", root_version="0.1.0-rc.1", cargo_version="0.1.0-rc.1")

    res = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0-rc.1",
        require_rust=True,
        require_channels=frozenset({"pypi", "npm", "crates.io"}),
        artifacts_dir=dist_dir,
    )
    assert {a.artifact_type for a in res.artifacts} == {
        "python_wheel",
        "python_sdist",
        "npm_tarball",
        "rust_crate",
    }
    assert {a.channel for a in res.artifacts} == {"pypi", "npm", "crates.io"}


def test_artifact_mismatch_and_structural_error_modes(tmp_path: Path):
    # Empty artifacts directory must fail.
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(vrp.ReleasePlanError, match="No release artifacts"):
        vrp.inspect_artifacts(empty_dir, "0.1.0")

    # Wheel METADATA Version mismatch.
    bad_whl = tmp_path / "bad_whl"
    _make_wheel(bad_whl, filename_version="0.1.0", metadata_version="0.1.1")
    with pytest.raises(vrp.ReleasePlanError, match="METADATA Version drift"):
        vrp.inspect_artifacts(bad_whl, "0.1.0")

    # Wheel filename version mismatch.
    bad_whl_name = tmp_path / "bad_whl_name"
    _make_wheel(bad_whl_name, filename_version="0.2.0", metadata_version="0.1.0")
    with pytest.raises(vrp.ReleasePlanError, match="Wheel filename"):
        vrp.inspect_artifacts(bad_whl_name, "0.1.0")

    # Python sdist PKG-INFO Version mismatch.
    bad_sdist = tmp_path / "bad_sdist"
    _make_sdist(bad_sdist, root_version="0.1.0", metadata_version="0.1.2")
    with pytest.raises(vrp.ReleasePlanError, match="PKG-INFO Version drift"):
        vrp.inspect_artifacts(bad_sdist, "0.1.0")

    # npm tarball package.json version mismatch.
    bad_npm = tmp_path / "bad_npm"
    _make_npm_tarball(bad_npm, filename_version="0.1.0", pkg_version="0.1.3")
    with pytest.raises(vrp.ReleasePlanError, match=r"package/package\.json version drift"):
        vrp.inspect_artifacts(bad_npm, "0.1.0")

    # Rust .crate Cargo.toml version mismatch.
    bad_crate = tmp_path / "bad_crate"
    _make_rust_crate(bad_crate, root_version="0.1.0", cargo_version="0.1.4")
    with pytest.raises(vrp.ReleasePlanError, match=r"Cargo\.toml version drift"):
        vrp.inspect_artifacts(bad_crate, "0.1.0")

    # Missing required Rust .crate or missing required channel.
    no_rust_dist = tmp_path / "no_rust_dist"
    _make_wheel(no_rust_dist)
    with pytest.raises(vrp.ReleasePlanError, match="Missing required Rust"):
        vrp.inspect_artifacts(no_rust_dist, "0.1.0", require_rust=True)
    with pytest.raises(vrp.ReleasePlanError, match="missing required channel"):
        vrp.inspect_artifacts(no_rust_dist, "0.1.0", require_channels=frozenset({"pypi", "npm"}))

    # Duplicate filenames across subdirectories.
    dup_dist = tmp_path / "dup_dist"
    _make_npm_tarball(dup_dist / "a")
    _make_npm_tarball(dup_dist / "b")
    with pytest.raises(vrp.ReleasePlanError, match="Duplicate artifact filename"):
        vrp.inspect_artifacts(dup_dist, "0.1.0")


def test_artifact_manifest_determinism_separation_and_tamper_detection(tmp_path: Path):
    repo = _write_minimal_repo(tmp_path / "repo", version="0.1.0", rust_version="0.1.0")
    dist_dir = tmp_path / "dist"
    _make_all_artifacts(dist_dir)

    manifest_a = tmp_path / "manifest-a.json"
    manifest_b = tmp_path / "manifest-b.json"

    res_a = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0",
        require_rust=True,
        artifacts_dir=dist_dir,
        write_manifest_path=manifest_a,
    )
    res_b = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0",
        require_rust=True,
        artifacts_dir=dist_dir,
        write_manifest_path=manifest_b,
    )
    assert res_a.manifest_sha256 is not None
    assert res_a.manifest_sha256 == res_b.manifest_sha256
    assert manifest_a.read_bytes() == manifest_b.read_bytes()

    # Verify manifest passes both in full-repo mode and checkout-free --manifest-only mode.
    res_verified = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0",
        require_rust=True,
        artifacts_dir=dist_dir,
        verify_manifest_path=manifest_a,
    )
    assert res_verified.manifest_sha256 == res_a.manifest_sha256
    assert (
        vrp.main(
            [
                "--manifest-only",
                "--expect-tag",
                "v0.1.0",
                "--require-rust",
                "--artifacts-dir",
                str(dist_dir),
                "--verify-manifest",
                str(manifest_a),
            ]
        )
        == 0
    )

    # Reject publication-evidence fields mixed into the immutable artifact manifest.
    mutated_evidence = json.loads(manifest_a.read_text(encoding="utf-8"))
    mutated_evidence["publication_status"] = "published"
    bad_evidence_manifest = tmp_path / "manifest-with-evidence.json"
    bad_evidence_manifest.write_text(json.dumps(mutated_evidence), encoding="utf-8")
    with pytest.raises(vrp.ReleasePlanError, match="publication-evidence"):
        vrp.verify_artifact_manifest(bad_evidence_manifest, dist_dir)

    mutated_entry = json.loads(manifest_a.read_text(encoding="utf-8"))
    mutated_entry["artifacts"][0]["published"] = True
    bad_entry_manifest = tmp_path / "manifest-entry-evidence.json"
    bad_entry_manifest.write_text(json.dumps(mutated_entry), encoding="utf-8")
    with pytest.raises(vrp.ReleasePlanError, match="publication-evidence"):
        vrp.verify_artifact_manifest(bad_entry_manifest, dist_dir)

    # Reject path traversal in manifest relpath.
    traversal = json.loads(manifest_a.read_text(encoding="utf-8"))
    traversal["artifacts"][0]["relpath"] = "../escape.whl"
    traversal_manifest = tmp_path / "manifest-traversal.json"
    traversal_manifest.write_text(json.dumps(traversal), encoding="utf-8")
    with pytest.raises(vrp.ReleasePlanError, match="Unsafe artifact relpath"):
        vrp.verify_artifact_manifest(traversal_manifest, dist_dir)

    # Tamper with artifact bytes (valid archive with same version & byte count, different content).
    _make_npm_tarball(dist_dir, readme=b"# XFLOCK\n")
    with pytest.raises(vrp.ReleasePlanError, match="SHA-256 tamper detected"):
        vrp.verify_artifact_manifest(manifest_a, dist_dir)

    # Restore exact npm tarball, then test extra unmanifested artifact detection.
    _make_npm_tarball(dist_dir, readme=b"# xflock\n")
    vrp.verify_artifact_manifest(manifest_a, dist_dir)
    extra = _make_npm_tarball(dist_dir, pkg_name="xflock-extra", filename_version="0.1.0")
    with pytest.raises(vrp.ReleasePlanError, match="Unmanifested artifact"):
        vrp.verify_artifact_manifest(manifest_a, dist_dir)
    extra.unlink()

    # Missing manifested artifact detection.
    (dist_dir / "xflock-0.1.0.crate").unlink()
    with pytest.raises(vrp.ReleasePlanError, match="missing from"):
        vrp.verify_artifact_manifest(manifest_a, dist_dir)


def test_cli_error_exit_codes_and_json_output(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    repo = _write_minimal_repo(tmp_path / "repo", version="0.1.0")

    # Valid --json output.
    rc_ok = vrp.main(["--repo-root", str(repo), "--expect-tag", "v0.1.0", "--json"])
    assert rc_ok == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "0.1.0"
    assert payload["expected_tag"] == "v0.1.0"

    # Mutually exclusive flags and missing required flags return exit code 1 with stderr.
    for bad_argv in (
        ["--repo-root", str(repo), "--json", "--extract-notes", "0.1.0"],
        ["--repo-root", str(repo), "--write-manifest", str(tmp_path / "m.json")],
        ["--repo-root", str(repo), "--verify-manifest", str(tmp_path / "m.json")],
        ["--manifest-only", "--artifacts-dir", str(tmp_path)],
        ["--repo-root", str(repo), "--expect-tag", "v9.9.9"],
    ):
        rc = vrp.main(bad_argv)
        assert rc == 1
        err = capsys.readouterr().err
        assert err.startswith("error: ")


def test_artifact_filename_package_name_channel_completeness_and_commit_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    # 1. Wrong archive filename (version mismatch on sdist/npm/crate) fails loudly.
    bad_sdist_dir = tmp_path / "bad_sdist_name"
    sdist_010 = _make_sdist(bad_sdist_dir, root_version="0.1.0", metadata_version="0.1.0")
    sdist_010.rename(bad_sdist_dir / "xflock-9.9.9.tar.gz")
    with pytest.raises(vrp.ReleasePlanError, match="sdist filename"):
        vrp.inspect_artifacts(bad_sdist_dir, "0.1.0")

    bad_npm_dir = tmp_path / "bad_npm_name"
    _make_npm_tarball(bad_npm_dir, filename_version="9.9.9", pkg_version="0.1.0")
    with pytest.raises(vrp.ReleasePlanError, match="npm tarball filename"):
        vrp.inspect_artifacts(bad_npm_dir, "0.1.0")

    bad_crate_dir = tmp_path / "bad_crate_name"
    crate_010 = _make_rust_crate(bad_crate_dir, root_version="0.1.0", cargo_version="0.1.0")
    crate_010.rename(bad_crate_dir / "xflock-9.9.9.crate")
    with pytest.raises(vrp.ReleasePlanError, match="Rust crate filename"):
        vrp.inspect_artifacts(bad_crate_dir, "0.1.0")

    # 2. Wrong package name inside metadata fails loudly.
    wrong_pkg_dir = tmp_path / "wrong_pkg"
    _make_npm_tarball(wrong_pkg_dir, pkg_name="evilpkg", filename_version="0.1.0")
    with pytest.raises(vrp.ReleasePlanError, match="name mismatch"):
        vrp.inspect_artifacts(wrong_pkg_dir, "0.1.0")

    # 3. `--require-channels pypi` requires BOTH wheel AND sdist (wheel-only fails).
    wheel_only_dir = tmp_path / "wheel_only"
    _make_wheel(wheel_only_dir, filename_version="0.1.0")
    with pytest.raises(vrp.ReleasePlanError, match="python_sdist"):
        vrp.inspect_artifacts(wheel_only_dir, "0.1.0", require_channels=frozenset({"pypi"}))

    # 4. Duplicate artifact type (two wheels with distinct platform tags) fails loudly.
    dup_dir = tmp_path / "dup_wheels"
    _make_wheel(dup_dir / "a", filename_version="0.1.0")
    whl_b = _make_wheel(dup_dir / "b", filename_version="0.1.0")
    whl_b.rename(dup_dir / "b" / "xflock-0.1.0-py3-none-linux_x86_64.whl")
    with pytest.raises(vrp.ReleasePlanError, match="Duplicate release artifact type"):
        vrp.inspect_artifacts(dup_dir, "0.1.0")

    # 5. `--manifest-only --expect-commit` and `--expect-version` catch commit/version drift.
    full_dir = tmp_path / "full_dist"
    _make_wheel(full_dir, filename_version="0.1.0")
    _make_sdist(full_dir, root_version="0.1.0")
    _make_npm_tarball(full_dir, filename_version="0.1.0")
    _make_rust_crate(full_dir, root_version="0.1.0")
    records = vrp.inspect_artifacts(
        full_dir,
        "0.1.0",
        require_rust=True,
        require_channels=frozenset({"pypi", "npm", "crates.io"}),
    )
    manifest_path = tmp_path / "release-manifest.json"
    vrp.write_artifact_manifest(
        vrp.build_artifact_manifest("0.1.0", records, source_commit="a" * 40, release_tag="v0.1.0"),
        manifest_path,
    )
    assert (
        vrp.main(
            [
                "--manifest-only",
                "--artifacts-dir",
                str(full_dir),
                "--verify-manifest",
                str(manifest_path),
                "--expect-tag",
                "v0.1.0",
                "--expect-version",
                "0.1.0",
                "--expect-commit",
                "a" * 40,
                "--require-rust",
                "--require-channels",
                "pypi,npm,crates.io",
            ]
        )
        == 0
    )
    capsys.readouterr()
    assert (
        vrp.main(
            [
                "--manifest-only",
                "--artifacts-dir",
                str(full_dir),
                "--verify-manifest",
                str(manifest_path),
                "--expect-commit",
                "b" * 40,
            ]
        )
        == 1
    )
    assert "source_commit" in capsys.readouterr().err

    # 6. Inline trailing HTML comment after an earlier standalone comment preserves content.
    changelog = (
        "# Changelog\n\n"
        "## [0.1.0]\n\n"
        "<!-- section note -->\n"
        "- Important release item\n"
        "- Another item <!-- inline note -->\n\n"
        "<!-- This document follows common-doc-guidelines.md.\n"
        "See github.com/jlevy/practical-prose and review guidelines before editing.\n"
        "-->\n"
    )
    notes = vrp.extract_changelog_notes(changelog, "0.1.0")
    assert "Important release item" in notes
    assert "Another item <!-- inline note -->" in notes
    assert "common-doc-guidelines.md" not in notes
