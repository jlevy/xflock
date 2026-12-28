import ast
import contextlib
import gzip
import io
import json
import os
import re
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
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from devtools import set_version  # noqa: E402
from devtools import verify_release_plan as vrp  # noqa: E402

RELEASE_SCRIPTS = (
    REPO_ROOT / "devtools" / "verify_release_plan.py",
    REPO_ROOT / "devtools" / "set_version.py",
)


def _write_minimal_repo(
    root: Path,
    *,
    version: str = "0.1.0",
    ts_version: str | None = None,
    rust_version: str | None = None,
    lock_version: str | None = None,
    pyproject_toml: str = '[project]\nname = "xflock"\ndynamic = ["version"]\n',
    changelog: str | None = None,
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "VERSION").write_text(f"{version}\n", encoding="utf-8")

    ts_dir = root / "typescript"
    ts_dir.mkdir(parents=True, exist_ok=True)
    package_json = {
        "name": "xflock",
        "version": version if ts_version is None else ts_version,
        "type": "module",
        "devDependencies": {"version": "3.2.1", "other": "1.0.0"},
    }
    (ts_dir / "package.json").write_text(
        json.dumps(package_json, indent=2) + "\n", encoding="utf-8"
    )

    rust_dir = root / "rust"
    rust_dir.mkdir(parents=True, exist_ok=True)
    cargo_version = version if rust_version is None else rust_version
    (rust_dir / "Cargo.toml").write_text(
        f'[package]\nname = "xflock"\nversion = "{cargo_version}"\nedition = "2024"\n\n'
        '[dependencies.demo]\nversion = "3.2.1"\n',
        encoding="utf-8",
    )
    registry = '"registry+https://github.com/rust-lang/crates.io-index"'
    (rust_dir / "Cargo.lock").write_text(
        "version = 4\n\n"
        f'[[package]]\nname = "demo"\nversion = "3.2.1"\nsource = {registry}\n\n'
        f'[[package]]\nname = "xflock"\nversion = "{lock_version or version}"\n'
        'dependencies = [\n "demo",\n]\n',
        encoding="utf-8",
    )

    py_dir = root / "python"
    py_dir.mkdir(parents=True, exist_ok=True)
    (py_dir / "pyproject.toml").write_text(pyproject_toml, encoding="utf-8")

    if changelog is None:
        changelog = (
            "# Changelog\n\n"
            "## [Unreleased]\n\n"
            f"## [{version}]\n\n"
            "### Features\n\n"
            "- **Initial release**: Multi-language `xflock f01` support.\n\n"
            "<!-- This document follows common-doc-guidelines.md.\n"
            "See github.com/jlevy/practical-prose and review guidelines before editing.\n"
            "-->\n"
        )
    (root / "CHANGELOG.md").write_text(changelog, encoding="utf-8")
    return root


_PYTHON_SOURCES = [
    "__main__.py",
    "_cli.py",
    "_fs.py",
    "_liveness.py",
    "_protocol.py",
    "locking.py",
    "py.typed",
]
_RUST_SOURCES = [
    "fs.rs",
    "liveness.rs",
    "locking.rs",
    "locking/fault_tests.rs",
    "protocol.rs",
]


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
        for name in _PYTHON_SOURCES:
            zf.writestr(f"{pkg_name}/{name}", "")
        for name in ("WHEEL", "RECORD", "licenses/LICENSE"):
            zf.writestr(f"{pkg_name}-{filename_version}.dist-info/{name}", "")
        zf.writestr(
            f"{pkg_name}-{filename_version}.dist-info/entry_points.txt",
            "[console_scripts]\nxflock = xflock._cli:main\n",
        )
        zf.writestr(
            f"{pkg_name}-{filename_version}.dist-info/METADATA",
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
        for name in _PYTHON_SOURCES:
            _add_tar_bytes(tf, f"{root}/src/{pkg_name}/{name}", b"")
        for name in ("README.md", "LICENSE", "pyproject.toml"):
            _add_tar_bytes(tf, f"{root}/{name}", b"")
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
        _add_tar_bytes(tf, "package/LICENSE", b"MIT\n")
        _add_tar_bytes(tf, "package/dist/index.mjs", b"export {};\n")
        _add_tar_bytes(tf, "package/dist/index.d.mts", b"export {};\n")
    return tgz_path


def _make_rust_crate(
    dest_dir: Path,
    *,
    crate_name: str = "xflock",
    root_version: str = "0.1.0",
    cargo_version: str | None = None,
    lib_rs: bytes = b"//! xflock\n",
    build: str = "false",
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    ver = root_version if cargo_version is None else cargo_version
    crate_path = dest_dir / f"{crate_name}-{root_version}.crate"
    root = f"{crate_name}-{root_version}"
    cargo_toml = (
        f'[package]\nname = "{crate_name}"\nversion = "{ver}"\nedition = "2024"\nbuild = {build}\n'
    ).encode()
    with _open_deterministic_targz(crate_path) as tf:
        _add_tar_bytes(tf, f"{root}/Cargo.toml", cargo_toml)
        _add_tar_bytes(tf, f"{root}/src/lib.rs", lib_rs)
        for name in _RUST_SOURCES:
            _add_tar_bytes(tf, f"{root}/src/{name}", b"")
        for name in ("Cargo.lock", "README.md", "LICENSE"):
            _add_tar_bytes(tf, f"{root}/{name}", b"")
    return crate_path


def _make_all_artifacts(dest_dir: Path, *, semver: str = "0.1.0", pep440: str = "0.1.0") -> None:
    _make_wheel(dest_dir, filename_version=pep440, metadata_version=pep440)
    _make_sdist(dest_dir, root_version=pep440, metadata_version=pep440)
    _make_npm_tarball(dest_dir, filename_version=semver, pkg_version=semver)
    _make_rust_crate(dest_dir, root_version=semver, cargo_version=semver)


@pytest.mark.parametrize("script", RELEASE_SCRIPTS, ids=lambda p: p.name)
def test_release_scripts_use_stdlib_only(script: Path):
    tree = ast.parse(script.read_text(encoding="utf-8"), filename=str(script))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imported.add(node.module.split(".")[0])

    non_stdlib = sorted(imported - sys.stdlib_module_names - {"devtools"})
    assert non_stdlib == [], f"{script.name} imported non-stdlib modules: {non_stdlib}"


def test_live_repository_release_plan_and_changelog_conventions(
    capsys: pytest.CaptureFixture[str],
):
    version = vrp.read_version_file(REPO_ROOT / "VERSION")
    result = vrp.verify_release_plan(
        REPO_ROOT,
        expect_tag=f"v{version}",
        extract_notes_version=version,
    )
    assert result.version == version
    assert result.expected_tag == f"v{version}"
    assert result.checked_targets == (
        "VERSION",
        "typescript/package.json",
        "rust/Cargo.toml",
        "rust/Cargo.lock",
        "python/pyproject.toml",
        "CHANGELOG.md",
    )

    changelog_raw = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    assert "## [Unreleased]" in changelog_raw
    assert f"## [{version}]" in changelog_raw
    assert "strif" not in changelog_raw.lower()
    assert "<!-- This document follows common-doc-guidelines.md." in changelog_raw
    assert "common-doc-guidelines.md" not in result.changelog_notes

    rc = vrp.main(["--expect-tag", f"v{version}", "--extract-notes", version])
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


def test_typescript_package_drift_fails(tmp_path: Path):
    repo_pkg_drift = _write_minimal_repo(
        tmp_path / "pkg_drift", version="0.1.0", ts_version="0.1.1"
    )
    with pytest.raises(vrp.ReleasePlanError, match=r"typescript/package\.json version drift"):
        vrp.verify_release_plan(repo_pkg_drift)

    repo_missing_pkg = _write_minimal_repo(tmp_path / "missing_pkg", version="0.1.0")
    (repo_missing_pkg / "typescript" / "package.json").unlink()
    with pytest.raises(vrp.ReleasePlanError, match="Missing TypeScript package manifest"):
        vrp.verify_release_plan(repo_missing_pkg)


def test_rust_lockfile_is_required_and_drift_fails(tmp_path: Path):
    repo_drift = _write_minimal_repo(tmp_path / "drift", version="0.1.0", lock_version="0.2.0")
    with pytest.raises(vrp.ReleasePlanError, match=r"rust/Cargo\.lock version drift"):
        vrp.verify_release_plan(repo_drift)

    lock_path = repo_drift / "rust" / "Cargo.lock"
    # A registry crate of the same name is not this package.
    lock_path.write_text(
        '[[package]]\nname = "xflock"\nversion = "0.1.0"\nsource = "registry+https://example"\n',
        encoding="utf-8",
    )
    with pytest.raises(vrp.ReleasePlanError, match="exactly one local 'xflock' package"):
        vrp.verify_release_plan(repo_drift)

    lock_path.unlink()
    with pytest.raises(vrp.ReleasePlanError, match="Missing Rust lockfile"):
        vrp.verify_release_plan(repo_drift)


def _version_file_texts(repo: Path) -> dict[str, str]:
    paths = ("VERSION", "typescript/package.json", "rust/Cargo.toml", "rust/Cargo.lock")
    return {p: (repo / p).read_text(encoding="utf-8") for p in paths}


def test_set_version_updates_every_copy_the_verifier_checks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    changelog = "# Changelog\n\n## [9.8.7]\n\n- Next.\n\n## [0.1.0]\n\n- First.\n"
    repo = _write_minimal_repo(tmp_path / "repo", version="0.1.0", changelog=changelog)
    before = _version_file_texts(repo)

    # By hand: the verifier names each stale file, one at a time.
    (repo / "VERSION").write_text("9.8.7\n", encoding="utf-8")
    for stale in ("typescript/package.json", "rust/Cargo.toml", "rust/Cargo.lock"):
        with pytest.raises(vrp.ReleasePlanError, match=rf"^{re.escape(stale)} version drift"):
            vrp.verify_release_plan(repo)
        (repo / stale).write_text(before[stale].replace("0.1.0", "9.8.7"), encoding="utf-8")
    vrp.verify_release_plan(repo)
    by_hand = _version_file_texts(repo)

    # With the script: the same bytes, whether or not VERSION is already new.
    for argv in (["9.8.7"], []):
        for relpath, text in before.items():
            (repo / relpath).write_text(text, encoding="utf-8")
        if not argv:
            (repo / "VERSION").write_text("9.8.7\n", encoding="utf-8")
        assert set_version.main([*argv, "--repo-root", str(repo)]) == 0
        out = capsys.readouterr().out
        assert "rust/Cargo.lock" in out and "## [9.8.7]" in out
        assert _version_file_texts(repo) == by_hand
        vrp.verify_release_plan(repo)


def test_set_version_fails_without_writing_when_a_copy_is_not_found_once(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo = _write_minimal_repo(tmp_path / "repo", version="0.1.0")
    lock_entry = '[[package]]\nname = "xflock"\nversion = "0.1.0"\n'
    breakages = {
        "typescript/package.json": ['{"version": "0.1.0"}\n', '  "version": "0.1.0",\n' * 2],
        "rust/Cargo.toml": ['[package]\nname = "xflock"\n\n[lib]\nversion = "0.1.0"\n'],
        "rust/Cargo.lock": ["", lock_entry * 2],
    }
    for relpath, bad_texts in breakages.items():
        good_text = (repo / relpath).read_text(encoding="utf-8")
        for bad_text in bad_texts:
            (repo / relpath).write_text(bad_text, encoding="utf-8")
            before = _version_file_texts(repo)
            assert set_version.main(["9.8.7", "--repo-root", str(repo)]) == 1
            assert f"error: {relpath}: expected 1 version" in capsys.readouterr().err
            assert _version_file_texts(repo) == before
        (repo / relpath).write_text(good_text, encoding="utf-8")

    for bad_version in ("v9.8.7", "9.8", "9.8.7-dev.1"):
        assert set_version.main([bad_version, "--repo-root", str(repo)]) == 1
    assert (repo / "VERSION").read_text(encoding="utf-8") == "0.1.0\n"


def test_rust_cargo_toml_is_required_and_drift_and_workspace_inheritance(tmp_path: Path):
    repo_no_rust = _write_minimal_repo(tmp_path / "no_rust", version="0.1.0")
    (repo_no_rust / "rust" / "Cargo.toml").unlink()
    with pytest.raises(vrp.ReleasePlanError, match="Missing Rust manifest"):
        vrp.verify_release_plan(repo_no_rust)

    repo_rust_ok = _write_minimal_repo(tmp_path / "rust_ok", version="0.1.0")
    assert "rust/Cargo.toml" in vrp.verify_release_plan(repo_rust_ok).checked_targets

    repo_rust_drift = _write_minimal_repo(
        tmp_path / "rust_drift", version="0.1.0", rust_version="0.2.0"
    )
    with pytest.raises(vrp.ReleasePlanError, match=r"rust/Cargo\.toml version drift"):
        vrp.verify_release_plan(repo_rust_drift)

    repo_rust_ws = _write_minimal_repo(tmp_path / "rust_ws", version="0.1.0")
    (repo_rust_ws / "rust" / "Cargo.toml").write_text(
        '[workspace.package]\nversion = "0.1.0"\n\n'
        '[package]\nname = "xflock"\nversion.workspace = true\n',
        encoding="utf-8",
    )
    assert "rust/Cargo.toml" in vrp.verify_release_plan(repo_rust_ws).checked_targets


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

    (repo_dyn / "python" / "pyproject.toml").unlink()
    with pytest.raises(vrp.ReleasePlanError, match="Missing Python manifest"):
        vrp.verify_release_plan(repo_dyn)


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
        "- **First release**: Initial `xflock f01`.\n\n"
        "<!-- This document follows common-doc-guidelines.md.\n"
        "See github.com/jlevy/practical-prose and review guidelines before editing.\n"
        "-->\n"
    )
    notes_020 = vrp.extract_changelog_notes(multi_changelog, "0.2.0")
    assert "Added feature B." in notes_020
    assert "Example heading inside fenced code block." in notes_020
    assert "First release" not in notes_020

    notes_010 = vrp.extract_changelog_notes(multi_changelog, "0.1.0")
    assert notes_010 == "### Features\n\n- **First release**: Initial `xflock f01`."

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


def _git(cwd: Path, *args: str) -> str:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    for role in ("AUTHOR", "COMMITTER"):
        env[f"GIT_{role}_NAME"] = "Test"
        env[f"GIT_{role}_EMAIL"] = "test@example.com"
    proc = subprocess.run(
        ["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True
    )
    return proc.stdout.strip()


def _write_git_repo(tmp_path: Path) -> tuple[Path, str]:
    """A release repository whose `HEAD` is pushed to `main` of `origin`; returns its SHA."""
    bare_origin = tmp_path / "origin.git"
    bare_origin.mkdir()
    _git(bare_origin, "init", "--bare", "-b", "main")
    repo = _write_minimal_repo(tmp_path / "work", version="0.1.0")
    _git(repo, "init", "-b", "main")
    _git(repo, "remote", "add", "origin", str(bare_origin))
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "initial release files")
    _git(repo, "push", "origin", "main")
    _git(repo, "fetch", "origin", "main")
    return repo, _git(repo, "rev-parse", "HEAD")


def test_check_main_ancestry_against_real_git_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo, main_sha = _write_git_repo(tmp_path)
    ok = vrp.verify_release_plan(repo, expect_tag="v0.1.0", check_main_ancestry=True)
    assert ok.source_commit == main_sha

    _git(repo, "checkout", "-b", "unmerged-branch")
    (repo / "extra.txt").write_text("unmerged\n", encoding="utf-8")
    _git(repo, "add", "extra.txt")
    _git(repo, "commit", "-m", "unmerged commit")

    with pytest.raises(vrp.ReleasePlanError, match="not an ancestor"):
        vrp.verify_release_plan(repo, expect_tag="v0.1.0", check_main_ancestry=True)

    # A tag or a local branch named like the remote branch does not stand in for it.
    _git(repo, "tag", "origin/main", "HEAD")
    _git(repo, "branch", "origin/main", "HEAD")
    cli = ["--repo-root", str(repo), "--check-main-ancestry"]
    assert vrp.main(cli) == 1
    assert "not an ancestor" in capsys.readouterr().err
    assert vrp.main([*cli, "--main-ref", "refs/remotes/origin/main"]) == 1
    assert "not an ancestor" in capsys.readouterr().err
    assert vrp.main([*cli, "--main-ref", "origin/main"]) == 1
    assert "--main-ref must be a full ref name" in capsys.readouterr().err
    assert vrp.main([*cli, "--commit", main_sha]) == 0


def test_expect_commit_is_checked_in_every_mode(tmp_path: Path, capsys: pytest.CaptureFixture[str]):
    repo, head_sha = _write_git_repo(tmp_path)
    cli = ["--repo-root", str(repo)]
    assert vrp.main([*cli, "--expect-commit", head_sha]) == 0
    capsys.readouterr()
    assert vrp.main([*cli, "--expect-commit", "b" * 40]) == 1
    assert "--expect-commit" in capsys.readouterr().err

    # A manifest that names another commit is not a manifest of this checkout.
    dist_dir = tmp_path / "dist"
    _make_all_artifacts(dist_dir)
    manifest_path = tmp_path / "manifest.json"
    cli += ["--artifacts-dir", str(dist_dir)]
    assert vrp.main([*cli, "--write-manifest", str(manifest_path)]) == 0
    cli += ["--verify-manifest", str(manifest_path)]
    assert vrp.main(cli) == 0
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["source_commit"] == head_sha
    manifest["source_commit"] = "b" * 40
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    capsys.readouterr()
    assert vrp.main(cli) == 1
    assert "source_commit" in capsys.readouterr().err
    assert vrp.main([*cli, "--expect-commit", "b" * 40]) == 1

    # An empty value, such as an unset variable in a workflow, is not a missing flag.
    assert vrp.main([*cli[:2], "--commit", ""]) == 1
    assert vrp.main([*cli[:2], "--expect-commit", ""]) == 1

    # Outside a Git worktree there is no commit to compare.
    no_git = _write_minimal_repo(tmp_path / "no_git")
    assert vrp.main(["--repo-root", str(no_git), "--expect-commit", head_sha]) == 1


def test_a_manifest_names_the_commit_of_an_unchanged_checkout(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo, old_sha = _write_git_repo(tmp_path)
    changelog = repo / "CHANGELOG.md"
    changelog.write_text(changelog.read_text("utf-8") + "\n<!-- Note. -->\n", encoding="utf-8")
    _git(repo, "commit", "-a", "-m", "second commit")
    dist_dir = tmp_path / "dist"
    _make_all_artifacts(dist_dir)
    manifest_path = tmp_path / "manifest.json"
    check = ["--repo-root", str(repo), "--artifacts-dir", str(dist_dir)]
    write = [*check, "--write-manifest", str(manifest_path)]

    assert vrp.main([*check, "--commit", old_sha]) == 0
    capsys.readouterr()
    assert vrp.main([*write, "--commit", old_sha]) == 1
    assert "is not the checked-out commit" in capsys.readouterr().err

    changed = repo / "typescript" / "package.json"
    original = changed.read_bytes()
    changed.write_bytes(original + b"\n")
    for stage in (False, True):
        if stage:
            _git(repo, "add", ".")
        assert vrp.main(write) == 1
        err = capsys.readouterr().err
        assert "changed tracked files" in err and "typescript/package.json" in err
    changed.write_bytes(original)
    _git(repo, "add", ".")

    no_git = _write_minimal_repo(tmp_path / "no_git")
    assert vrp.main([*write, "--repo-root", str(no_git)]) == 1
    assert "not a Git repository root" in capsys.readouterr().err

    assert not manifest_path.exists()
    (repo / "untracked.txt").write_text("", encoding="utf-8")
    assert vrp.main(write) == 0


@pytest.mark.parametrize(
    "flag_argv",
    [
        ["--check-main-ancestry"],
        ["--commit", "HEAD"],
        ["--main-ref", "refs/remotes/origin/main"],
        ["--write-manifest", "manifest.json"],
        ["--repo-root", "."],
        ["--extract-notes", "0.1.0"],
    ],
    ids=lambda argv: argv[0],
)
def test_manifest_only_rejects_flags_it_would_ignore(
    flag_argv: list[str], tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    dist_dir = tmp_path / "dist"
    _make_all_artifacts(dist_dir)
    records = vrp.inspect_artifacts(dist_dir, "0.1.0")
    manifest_path = tmp_path / "manifest.json"
    vrp.write_artifact_manifest(vrp.build_artifact_manifest("0.1.0", records), manifest_path)
    cli = ["--manifest-only", "--artifacts-dir", str(dist_dir)]
    cli += ["--verify-manifest", str(manifest_path)]
    assert vrp.main(cli) == 0
    capsys.readouterr()
    assert vrp.main([*cli, *flag_argv]) == 1
    err = capsys.readouterr().err
    assert "--manifest-only cannot be combined with" in err
    assert flag_argv[0] in err


def test_main_ref_without_ancestry_check_is_rejected(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    repo = _write_minimal_repo(tmp_path / "repo")
    assert vrp.main(["--repo-root", str(repo), "--main-ref", "refs/heads/main"]) == 1
    assert "--main-ref requires --check-main-ancestry" in capsys.readouterr().err


def test_artifacts_validation_across_all_four_formats_and_prerelease(tmp_path: Path):
    repo = _write_minimal_repo(tmp_path / "repo_pre", version="0.1.0-rc.1")
    dist_dir = tmp_path / "dist_pre"
    _make_wheel(dist_dir / "python", filename_version="0.1.0rc1", metadata_version="0.1.0rc1")
    _make_sdist(dist_dir / "python", root_version="0.1.0rc1", metadata_version="0.1.0rc1")
    _make_npm_tarball(dist_dir / "npm", filename_version="0.1.0-rc.1", pkg_version="0.1.0-rc.1")
    _make_rust_crate(dist_dir / "rust", root_version="0.1.0-rc.1", cargo_version="0.1.0-rc.1")

    res = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0-rc.1",
        artifacts_dir=dist_dir,
    )
    assert {a.artifact_type for a in res.artifacts} == {
        "python_wheel",
        "python_sdist",
        "npm_tarball",
        "rust_crate",
    }
    assert {a.channel for a in res.artifacts} == {"pypi", "npm", "crates.io"}


def test_a_tag_is_rejected_while_a_readme_says_there_is_no_release(tmp_path: Path):
    repo, dist = _write_minimal_repo(tmp_path / "repo", version="0.1.0"), tmp_path / "dist"
    _make_all_artifacts(dist)
    readme = repo / "typescript" / "README.md"
    readme.write_text("There is no published release yet.\n", encoding="utf-8")
    vrp.verify_release_plan(repo, artifacts_dir=dist)  # A rehearsal has no tag.
    with pytest.raises(vrp.ReleasePlanError, match=r"typescript/README\.md says"):
        vrp.verify_release_plan(repo, expect_tag="v0.1.0", artifacts_dir=dist)
    readme.write_text("npm install xflock\n", encoding="utf-8")
    vrp.verify_release_plan(repo, expect_tag="v0.1.0", artifacts_dir=dist)


def test_artifact_mismatch_and_structural_error_modes(tmp_path: Path):
    # Every one of the four artifacts is required.
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(vrp.ReleasePlanError, match="missing release artifact") as empty_err:
        vrp.inspect_artifacts(empty_dir, "0.1.0")
    artifacts = {
        "python_wheel": "xflock-0.1.0-py3-none-any.whl",
        "python_sdist": "xflock-0.1.0.tar.gz",
        "npm_tarball": "xflock-0.1.0.tgz",
        "rust_crate": "xflock-0.1.0.crate",
    }
    for artifact_type, filename in artifacts.items():
        assert artifact_type in str(empty_err.value)
        partial = tmp_path / f"without_{artifact_type}"
        _make_all_artifacts(partial)
        assert len(vrp.inspect_artifacts(partial, "0.1.0")) == 4
        (partial / filename).unlink()
        with pytest.raises(
            vrp.ReleasePlanError, match=rf"missing release artifact.*{artifact_type}"
        ):
            vrp.inspect_artifacts(partial, "0.1.0")

    # Wheel METADATA Version mismatch.
    bad_whl = tmp_path / "bad_whl"
    _make_wheel(bad_whl, filename_version="0.1.0", metadata_version="0.1.1")
    with pytest.raises(vrp.ReleasePlanError, match="METADATA Version drift"):
        vrp.inspect_artifacts(bad_whl, "0.1.0")

    # Wheel filename: another version, a build tag, or tags of another platform.
    for index, bad_name in enumerate(
        (
            "xflock-0.2.0-py3-none-any.whl",
            "xflock-0.1.0-1evil-cp27-cp27mu-win32.whl",
            "xflock-0.1.0-py3-none-linux_x86_64.whl",
        )
    ):
        bad_whl_name = tmp_path / f"bad_whl_name_{index}"
        _make_wheel(bad_whl_name).rename(bad_whl_name / bad_name)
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

    # Duplicate filenames across subdirectories.
    dup_dist = tmp_path / "dup_dist"
    _make_npm_tarball(dup_dist / "a")
    _make_npm_tarball(dup_dist / "b")
    with pytest.raises(vrp.ReleasePlanError, match="Duplicate artifact filename"):
        vrp.inspect_artifacts(dup_dist, "0.1.0")


def _tar_member(name: str, member_type: bytes = tarfile.REGTYPE, link: str = "") -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.type = member_type
    info.linkname = link
    return info


def _zip_member(name: str, mode: int = 0o100644) -> zipfile.ZipInfo:
    info = zipfile.ZipInfo(name)
    info.filename = name  # On Windows, the constructor turns each backslash into a slash.
    info.external_attr = mode << 16
    return info


def _add_member(archive: Path, info: tarfile.TarInfo | zipfile.ZipInfo) -> None:
    """Add one empty member to a synthetic artifact."""
    if isinstance(info, zipfile.ZipInfo):
        with zipfile.ZipFile(archive, "a") as zf:
            zf.writestr(info, b"")
        return
    with tarfile.open(archive, "r:gz") as tf:
        members = [
            (m, extracted.read())
            for m in tf.getmembers()
            if (extracted := tf.extractfile(m)) is not None
        ]
    with _open_deterministic_targz(archive) as tf:
        for member, data in members:
            tf.addfile(member, io.BytesIO(data))
        tf.addfile(info)


_WHEEL = "xflock-0.1.0-py3-none-any.whl"
_SDIST = "xflock-0.1.0.tar.gz"
_NPM = "xflock-0.1.0.tgz"
_CRATE = "xflock-0.1.0.crate"


@pytest.mark.parametrize(
    ("archive", "info"),
    [
        # Files that would run or shadow code after an install, or during a build.
        (_WHEEL, _zip_member("evil.pth")),
        (_WHEEL, _zip_member("evil/__init__.py")),
        (_WHEEL, _zip_member("xflock/evil.py")),
        (_WHEEL, _zip_member("xflock/sub/evil.py")),
        (_WHEEL, _zip_member("xflock/_fast.so")),
        (_WHEEL, _zip_member("xflock-0.1.0.dist-info/extra.txt")),
        (_WHEEL, _zip_member("xflock-0.1.0.data/scripts/evil")),
        (_SDIST, _tar_member("xflock-0.1.0/setup.py")),
        (_SDIST, _tar_member("xflock-0.1.0/hatch_build.py")),
        (_NPM, _tar_member("package/binding.gyp")),
        (_NPM, _tar_member("package/dist/extra.mjs")),
        (_NPM, _tar_member("other/package.json")),
        (_SDIST, _tar_member("xflock-0.1.0/src/xflock/evil.py")),
        (_CRATE, _tar_member("xflock-0.1.0/build.rs")),
        (_CRATE, _tar_member("xflock-0.1.0/src/evil.rs")),
        (_CRATE, _tar_member("xflock-0.1.0/.cargo/config.toml")),
        (_CRATE, _tar_member("xflock-0.2.0/src/lib.rs")),
        # Names that leave the root directory.
        (_WHEEL, _zip_member("../evil.py")),
        (_WHEEL, _zip_member("xflock\\evil.py")),
        (_WHEEL, _zip_member("C:/evil.py")),
        (_SDIST, _tar_member("../evil.py")),
        (_SDIST, _tar_member("/etc/evil.py")),
        (_SDIST, _tar_member("xflock-0.1.0/src/xflock/../../evil.py")),
        (_SDIST, _tar_member("xflock-0.1.0//setup.py")),
        (_SDIST, _tar_member("./xflock-0.1.0/README.md")),
        (_CRATE, _tar_member("xflock-0.1.0/src/../../evil.rs")),
        (_CRATE, _tar_member("xflock-0.1.0/src/evil\\..\\x.rs")),
        # Members that are neither a file nor a directory, under allowed names.
        (_WHEEL, _zip_member("xflock/linked.py", mode=0o120777)),
        (_SDIST, _tar_member("xflock-0.1.0/README.md", tarfile.SYMTYPE, "/etc/passwd")),
        (_SDIST, _tar_member("xflock-0.1.0/LICENSE", tarfile.LNKTYPE, "xflock-0.1.0/PKG-INFO")),
        (_CRATE, _tar_member("xflock-0.1.0/src/pipe.rs", tarfile.FIFOTYPE)),
        (_CRATE, _tar_member("xflock-0.1.0/src/device.rs", tarfile.CHRTYPE)),
        # A second member of the same name replaces the first one on extraction.
        (_SDIST, _tar_member("xflock-0.1.0/src/xflock/__init__.py")),
        (_CRATE, _tar_member("xflock-0.1.0/src/lib.rs")),
        # A directory that holds no package file.
        (_SDIST, _tar_member("xflock-0.1.0/evil", tarfile.DIRTYPE)),
        (_SDIST, _tar_member("..", tarfile.DIRTYPE)),
    ],
    ids=lambda value: (
        value
        if isinstance(value, str)
        else (value.name if isinstance(value, tarfile.TarInfo) else value.filename)
    ),
)
def test_archive_with_an_unexpected_member_is_rejected(
    archive: str, info: tarfile.TarInfo | zipfile.ZipInfo, tmp_path: Path
):
    _make_all_artifacts(tmp_path)
    assert len(vrp.inspect_artifacts(tmp_path, "0.1.0")) == 4
    _add_member(tmp_path / archive, info)
    with pytest.raises(vrp.ReleasePlanError, match=rf"{re.escape(archive)}.* unexpected member"):
        vrp.inspect_artifacts(tmp_path, "0.1.0")


def test_archive_directories_of_package_files_are_accepted(tmp_path: Path):
    _make_all_artifacts(tmp_path)
    for name in ("xflock-0.1.0", "xflock-0.1.0/src/xflock"):
        _add_member(tmp_path / _SDIST, _tar_member(name, tarfile.DIRTYPE))
    assert len(vrp.inspect_artifacts(tmp_path, "0.1.0")) == 4


@pytest.mark.parametrize(
    "bad_entry_points",
    [
        "",
        "[console_scripts]\nxflock = xflock._cli:main\nevil = evil:main\n",
        "[console_scripts]\nxflock = xflock.evil:main\n",
    ],
)
def test_wheel_with_unexpected_entry_points_is_rejected(bad_entry_points: str, tmp_path: Path):
    _make_all_artifacts(tmp_path)
    whl = tmp_path / _WHEEL
    ep_name = "xflock-0.1.0.dist-info/entry_points.txt"
    with zipfile.ZipFile(whl) as zf:
        kept = {name: zf.read(name) for name in zf.namelist()}
    kept[ep_name] = bad_entry_points.encode("utf-8")
    with zipfile.ZipFile(whl, "w") as zf:
        for name, data in kept.items():
            zf.writestr(name, data)
    with pytest.raises(vrp.ReleasePlanError, match=r"entry_points\.txt mismatch"):
        vrp.inspect_artifacts(tmp_path, "0.1.0")


def _package_files() -> list[tuple[str, str]]:
    info = "xflock-0.1.0.dist-info"
    root = "xflock-0.1.0"
    python_sources = ["__init__.py", *_PYTHON_SOURCES]
    rust_sources = ["lib.rs", *_RUST_SOURCES]
    names = {
        _WHEEL: [
            *(f"xflock/{name}" for name in python_sources),
            *(
                f"{info}/{name}"
                for name in ("METADATA", "WHEEL", "RECORD", "entry_points.txt", "licenses/LICENSE")
            ),
        ],
        _SDIST: [
            *(f"{root}/src/xflock/{name}" for name in python_sources),
            *(f"{root}/{name}" for name in ("PKG-INFO", "README.md", "LICENSE", "pyproject.toml")),
        ],
        _NPM: [
            *(f"package/{name}" for name in ("package.json", "README.md", "LICENSE")),
            *(f"package/dist/{name}" for name in ("index.mjs", "index.d.mts")),
        ],
        _CRATE: [
            *(f"{root}/src/{name}" for name in rust_sources),
            *(f"{root}/{name}" for name in ("Cargo.toml", "Cargo.lock", "README.md", "LICENSE")),
        ],
    }
    return [(archive, name) for archive, members in names.items() for name in members]


@pytest.mark.parametrize(("archive", "removed"), _package_files())
def test_archive_must_contain_every_package_file(archive: str, removed: str, tmp_path: Path):
    _make_all_artifacts(tmp_path)
    path = tmp_path / archive
    if path.suffix == ".whl":
        with zipfile.ZipFile(path) as zf:
            kept = {name: zf.read(name) for name in zf.namelist() if name != removed}
        with zipfile.ZipFile(path, "w") as zf:
            for name, data in kept.items():
                zf.writestr(name, data)
    else:
        with tarfile.open(path, "r:gz") as tf:
            kept = {
                name: extracted.read()
                for name in tf.getnames()
                if name != removed and (extracted := tf.extractfile(name)) is not None
            }
        with _open_deterministic_targz(path) as tf:
            for name, data in kept.items():
                _add_tar_bytes(tf, name, data)
    with pytest.raises(vrp.ReleasePlanError, match=rf"is missing \['{re.escape(removed)}'\]"):
        vrp.inspect_artifacts(tmp_path, "0.1.0")


def test_the_lists_of_source_files_match_the_source_tree():
    for directory, listed in (
        (REPO_ROOT / "python" / "src" / "xflock", ["__init__.py", *_PYTHON_SOURCES]),
        (REPO_ROOT / "rust" / "src", ["lib.rs", *_RUST_SOURCES]),
    ):
        in_tree = {
            path.relative_to(directory).as_posix()
            for path in directory.rglob("*")
            if path.is_file() and path.suffix != ".pyc"
        }
        assert in_tree == set(listed), "update the lists here and in verify_release_plan.py"


@pytest.mark.parametrize("build", ['"src/gen.rs"', '["src/a.rs", "src/b.rs"]', "true"])
def test_a_crate_with_a_build_script_is_rejected(build: str, tmp_path: Path):
    _make_all_artifacts(tmp_path)
    _make_rust_crate(tmp_path, build=build)
    with pytest.raises(vrp.ReleasePlanError, match="build script"):
        vrp.inspect_artifacts(tmp_path, "0.1.0")


@pytest.mark.parametrize(
    "name",
    [
        "xflock-0.1.0.zip",
        "xflock-0.1.0.tar.bz2",
        "xflock-0.1.0-py3-none-any.whl.bak",
        "notes.txt",
        "python/.gitignore",
        "python/release-notes.md",
    ],
)
def test_other_files_next_to_the_artifacts_are_rejected(name: str, tmp_path: Path):
    _make_all_artifacts(tmp_path)
    records = vrp.inspect_artifacts(tmp_path, "0.1.0")
    # release.yml writes these two to the same directory.
    manifest_path = tmp_path / "release-manifest.json"
    vrp.write_artifact_manifest(vrp.build_artifact_manifest("0.1.0", records), manifest_path)
    (tmp_path / "release-notes.md").write_text("Notes.\n", encoding="utf-8")
    vrp.verify_artifact_manifest(manifest_path, tmp_path)

    (tmp_path / "python").mkdir()
    (tmp_path / name).write_text("", encoding="utf-8")
    for check in (
        lambda: vrp.inspect_artifacts(tmp_path, "0.1.0"),
        lambda: vrp.verify_artifact_manifest(manifest_path, tmp_path),
    ):
        with pytest.raises(vrp.ReleasePlanError, match=rf"unexpected file.*{re.escape(name)}"):
            check()


def test_artifact_manifest_determinism_separation_and_tamper_detection(tmp_path: Path):
    repo, _ = _write_git_repo(tmp_path)
    dist_dir = tmp_path / "dist"
    _make_all_artifacts(dist_dir)

    manifest_a = tmp_path / "manifest-a.json"
    manifest_b = tmp_path / "manifest-b.json"

    res_a = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0",
        artifacts_dir=dist_dir,
        write_manifest_path=manifest_a,
    )
    res_b = vrp.verify_release_plan(
        repo,
        expect_tag="v0.1.0",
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

    # 3. `--manifest-only --expect-commit` and `--expect-version` catch commit/version drift.
    full_dir = tmp_path / "full_dist"
    _make_wheel(full_dir, filename_version="0.1.0")
    _make_sdist(full_dir, root_version="0.1.0")
    _make_npm_tarball(full_dir, filename_version="0.1.0")
    _make_rust_crate(full_dir, root_version="0.1.0")
    records = vrp.inspect_artifacts(full_dir, "0.1.0")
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

    # 4. Inline trailing HTML comment after an earlier standalone comment preserves content.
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
