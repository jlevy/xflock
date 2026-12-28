#!/usr/bin/env python3
"""
Verify synchronized multi-language release identity, changelog notes, and artifacts.

Enforces root `VERSION` as the single version authority across Git tags,
`typescript/package.json`, `rust/Cargo.toml`, `rust/Cargo.lock`, `python/pyproject.toml`,
`CHANGELOG.md`, and optional built release artifacts (Python wheel/sdist, npm `.tgz`, Rust
`.crate`). Produces and verifies an immutable SHA-256 artifact manifest cleanly separated
from publication evidence. `set_version.py` writes the copies that this script checks.

Zero third-party dependencies (Python 3.11+ standard library only).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import zipfile
from dataclasses import dataclass
from email.parser import Parser
from pathlib import Path
from typing import Any, cast

REPO_ROOT = Path(__file__).resolve().parent.parent

ARTIFACT_MANIFEST_SCHEMA = "xflock-artifact-manifest/v1"
ARTIFACT_MANIFEST_RECORD_KIND = "artifact_manifest"

# Artifact manifests are frozen after validation and must never be mutated with
# downstream workflow or registry publication status (`release-engineering-rules`).
FORBIDDEN_EVIDENCE_KEYS = frozenset(
    {
        "channel_results",
        "evidence",
        "publication_state",
        "publication_status",
        "published",
        "published_at",
        "registry_responses",
        "release_evidence",
        "verified_at",
    }
)

# A full ref name: Git would resolve a short `origin/main` to a tag or branch of that name first.
DEFAULT_MAIN_REF = "refs/remotes/origin/main"

EXPECTED_PACKAGE_NAME = "xflock"
VALID_CHANNELS = frozenset({"pypi", "npm", "crates.io"})
VALID_ARTIFACT_TYPES = frozenset({"python_wheel", "python_sdist", "npm_tarball", "rust_crate"})
# What release.yml writes to the artifacts directory besides the four artifacts.
_OTHER_RELEASE_FILES = frozenset({"release-manifest.json", "release-notes.md"})

# Every source file of the Python package and of the crate. An archive must have all of them and
# no other, so a new module needs an entry here. A test compares the lists with the source tree.
_PYTHON_SOURCES = (
    "__init__.py",
    "__main__.py",
    "_cli.py",
    "_fs.py",
    "_liveness.py",
    "_protocol.py",
    "locking.py",
    "py.typed",
)
_EXPECTED_WHEEL_ENTRY_POINTS = "[console_scripts]\nxflock = xflock._cli:main\n"
_RUST_SOURCES = (
    "fs.rs",
    "lib.rs",
    "liveness.rs",
    "locking.rs",
    "locking/fault_tests.rs",
    "protocol.rs",
)

# The release grammar: SemVer limited to the prereleases that map one-to-one to PEP 440 and
# sort in the same order on PyPI, npm, and crates.io.
_VERSION_RE = re.compile(
    r"(?P<base>(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*))"
    r"(?:-(?P<label>alpha|beta|rc)\.(?P<number>0|[1-9][0-9]*))?"
)
_PEP440_LABELS = {"alpha": "a", "beta": "b", "rc": "rc"}

_CHANGELOG_H2_RE = re.compile(r"^##\s+")
_CHANGELOG_RELEASE_H2_RE = re.compile(
    r"^##\s+\[(?P<label>[^\]]+)\](?:\s*(?:[-–—]\s*\S.*|\([^)]+\)))?\s*$"
)
_FENCE_RE = re.compile(r"^[ \t]*(?P<fence>`{3,}|~{3,})")
_HEX_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

_GIT_ENV_SCRUB = (
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
)


class ReleasePlanError(ValueError):
    """Raised when release identity, changelog, artifact, or manifest checks fail."""


@dataclass(frozen=True, slots=True)
class ArtifactRecord:
    """Immutable identity and digest of one validated packaged release artifact."""

    filename: str
    relpath: str
    channel: str
    artifact_type: str
    package_name: str
    package_version: str
    size_bytes: int
    sha256: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifact_type": self.artifact_type,
            "channel": self.channel,
            "filename": self.filename,
            "package_name": self.package_name,
            "package_version": self.package_version,
            "relpath": self.relpath,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
        }


@dataclass(frozen=True, slots=True)
class ArtifactManifest:
    """Frozen build-and-validation artifact manifest, separate from publication evidence."""

    schema_version: str
    record_kind: str
    release_version: str
    release_tag: str
    source_commit: str | None
    artifacts: tuple[ArtifactRecord, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifacts": [a.to_dict() for a in self.artifacts],
            "record_kind": self.record_kind,
            "release_tag": self.release_tag,
            "release_version": self.release_version,
            "schema_version": self.schema_version,
            "source_commit": self.source_commit,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n"


@dataclass(frozen=True, slots=True)
class ReleasePlanResult:
    """Structured outcome of a full release-plan verification run."""

    version: str
    expected_tag: str | None
    source_commit: str | None
    checked_targets: tuple[str, ...]
    changelog_notes: str
    artifacts: tuple[ArtifactRecord, ...]
    manifest_sha256: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "artifacts": [a.to_dict() for a in self.artifacts],
            "checked_targets": list(self.checked_targets),
            "expected_tag": self.expected_tag,
            "manifest_sha256": self.manifest_sha256,
            "source_commit": self.source_commit,
            "version": self.version,
        }


def _as_dict(obj: object) -> dict[str, Any] | None:
    return cast("dict[str, Any]", obj) if isinstance(obj, dict) else None


def _as_list(obj: object) -> list[Any] | None:
    return cast("list[Any]", obj) if isinstance(obj, list) else None


def _git_env() -> dict[str, str]:
    return {k: v for k, v in os.environ.items() if k not in _GIT_ENV_SCRUB}


def _match_version(version: str) -> re.Match[str]:
    match = _VERSION_RE.fullmatch(version)
    if match is None:
        raise ReleasePlanError(
            f"Invalid release version {version!r}: expected 'X.Y.Z' or "
            "'X.Y.Z-(alpha|beta|rc).N' (no leading 'v' and no '+build' metadata)"
        )
    return match


def validate_semver(version: str) -> str:
    """Validate a release version: `X.Y.Z` or `X.Y.Z-(alpha|beta|rc).N`."""
    return _match_version(version).group()


def semver_to_pep440(version: str) -> str:
    """Convert a release version to canonical PEP 440 for Python wheel and sdist metadata."""
    match = _match_version(version)
    if match["label"] is None:
        return match["base"]
    return f"{match['base']}{_PEP440_LABELS[match['label']]}{match['number']}"


def read_version_file(version_path: Path) -> str:
    """Read and validate the root `VERSION` file as the single version authority."""
    if not version_path.is_file():
        raise ReleasePlanError(f"Missing root VERSION file: {version_path}")
    raw = version_path.read_text(encoding="utf-8")
    if not raw:
        raise ReleasePlanError(f"Root VERSION file is empty: {version_path}")
    stripped_eol = raw[:-2] if raw.endswith("\r\n") else raw[:-1] if raw.endswith("\n") else raw
    if "\n" in stripped_eol or "\r" in stripped_eol:
        raise ReleasePlanError(
            f"Root VERSION file must contain a single line, got multiple lines in {version_path}"
        )
    if stripped_eol != stripped_eol.strip():
        raise ReleasePlanError(
            f"Root VERSION file contains leading or trailing spaces: {stripped_eol!r}"
        )
    return validate_semver(stripped_eol)


def verify_expect_tag(version: str, expect_tag: str) -> str:
    """Verify that the release tag matches `v{version}` verbatim."""
    expected = f"v{validate_semver(version)}"
    if expect_tag != expected:
        raise ReleasePlanError(
            f"Release tag mismatch: --expect-tag is {expect_tag!r}, "
            f"but root VERSION {version!r} requires {expected!r}"
        )
    return expect_tag


def resolve_git_commit(repo_root: Path, commit_ref: str = "HEAD") -> str | None:
    """Resolve `commit_ref` when `repo_root` is itself a Git worktree; otherwise return None."""
    root_resolved = repo_root.resolve()
    env = _git_env()
    top = subprocess.run(
        ["git", "-C", str(root_resolved), "rev-parse", "--show-toplevel"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if top.returncode != 0:
        return None
    if Path(top.stdout.strip()).resolve() != root_resolved:
        return None

    rev = subprocess.run(
        ["git", "-C", str(root_resolved), "rev-parse", "--verify", f"{commit_ref}^{{commit}}"],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if rev.returncode != 0:
        detail = rev.stderr.strip() or rev.stdout.strip() or "unknown git error"
        raise ReleasePlanError(f"Could not resolve Git commit {commit_ref!r}: {detail}")
    return rev.stdout.strip()


def _require_checked_out(repo_root: Path, commit: str | None) -> None:
    """Require that the tracked files of `repo_root` are those of `commit`."""
    head = resolve_git_commit(repo_root)
    if head is None:
        raise ReleasePlanError(f"{repo_root} is not a Git repository root")
    if commit != head:
        raise ReleasePlanError(f"Commit {commit!r} is not the checked-out commit {head!r}")
    status = subprocess.run(
        ["git", "-C", str(repo_root), "status", "--porcelain", "--untracked-files=no"],
        env=_git_env(),
        capture_output=True,
        text=True,
        check=False,
    )
    if status.returncode != 0 or status.stdout:
        raise ReleasePlanError(
            f"{repo_root} has changed tracked files:\n{status.stdout}{status.stderr}"
        )


def verify_main_ancestry(
    repo_root: Path,
    commit_ref: str = "HEAD",
    main_ref: str = DEFAULT_MAIN_REF,
) -> str:
    """Verify `git merge-base --is-ancestor <commit_ref> <main_ref>` inside `repo_root`."""
    if not main_ref.startswith("refs/"):
        raise ReleasePlanError(
            f"--main-ref must be a full ref name such as {DEFAULT_MAIN_REF!r}, got {main_ref!r}"
        )
    root_resolved = repo_root.resolve()
    env = _git_env()

    commit_sha = resolve_git_commit(root_resolved, commit_ref)
    if commit_sha is None:
        raise ReleasePlanError(f"{root_resolved} is not a Git repository root")

    main_sha = resolve_git_commit(root_resolved, main_ref)
    if main_sha is None:
        raise ReleasePlanError(f"Could not resolve main ref {main_ref!r} in {root_resolved}")

    proc = subprocess.run(
        ["git", "-C", str(root_resolved), "merge-base", "--is-ancestor", commit_sha, main_sha],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return commit_sha
    if proc.returncode == 1:
        raise ReleasePlanError(
            f"Release commit {commit_ref!r} ({commit_sha}) is not an ancestor of "
            f"{main_ref!r} ({main_sha})"
        )
    detail = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
    raise ReleasePlanError(f"git merge-base --is-ancestor {commit_ref} {main_ref} failed: {detail}")


def verify_typescript_package(repo_root: Path, expected_version: str) -> str:
    """Verify that `typescript/package.json` declares `expected_version`."""
    pkg_path = repo_root / "typescript" / "package.json"
    if not pkg_path.is_file():
        raise ReleasePlanError(f"Missing TypeScript package manifest: {pkg_path}")
    try:
        parsed = json.loads(pkg_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ReleasePlanError(f"Invalid JSON in {pkg_path}: {exc}") from exc
    pkg_dict = _as_dict(parsed)
    if pkg_dict is None:
        raise ReleasePlanError(f"Expected JSON object in {pkg_path}")
    actual_version = pkg_dict.get("version")
    if not isinstance(actual_version, str) or actual_version != expected_version:
        raise ReleasePlanError(
            f"typescript/package.json version drift: found {actual_version!r}, "
            f"expected {expected_version!r}"
        )
    return "typescript/package.json"


def _extract_cargo_package_version(cargo_data: dict[str, Any], source_label: str) -> str:
    pkg = _as_dict(cargo_data.get("package"))
    if pkg is None:
        raise ReleasePlanError(f"{source_label} is missing [package] table")
    raw_version = pkg.get("version")
    if isinstance(raw_version, str):
        return raw_version
    version_table = _as_dict(raw_version)
    if version_table is not None and version_table.get("workspace") is True:
        workspace = _as_dict(cargo_data.get("workspace"))
        ws_pkg = _as_dict(workspace.get("package")) if workspace is not None else None
        ws_ver = ws_pkg.get("version") if ws_pkg is not None else None
        if isinstance(ws_ver, str):
            return ws_ver
        raise ReleasePlanError(
            f"{source_label} sets package.version.workspace = true without "
            "[workspace.package].version"
        )
    raise ReleasePlanError(
        f"{source_label} [package].version must be a string, got {raw_version!r}"
    )


def verify_rust_crate_manifest(repo_root: Path, expected_version: str) -> str:
    """Verify that `rust/Cargo.toml` declares `expected_version`."""
    cargo_path = repo_root / "rust" / "Cargo.toml"
    if not cargo_path.is_file():
        raise ReleasePlanError(f"Missing Rust manifest: {cargo_path}")

    try:
        parsed = tomllib.loads(cargo_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleasePlanError(f"Invalid TOML in {cargo_path}: {exc}") from exc

    actual_version = _extract_cargo_package_version(parsed, "rust/Cargo.toml")
    if actual_version != expected_version:
        raise ReleasePlanError(
            f"rust/Cargo.toml version drift: found {actual_version!r}, "
            f"expected {expected_version!r}"
        )
    return "rust/Cargo.toml"


def verify_rust_lockfile(repo_root: Path, expected_version: str) -> str:
    """Verify the entry of the crate itself in `rust/Cargo.lock`, which `--locked` compares."""
    lock_path = repo_root / "rust" / "Cargo.lock"
    if not lock_path.is_file():
        raise ReleasePlanError(f"Missing Rust lockfile: {lock_path}")
    try:
        parsed = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleasePlanError(f"Invalid TOML in {lock_path}: {exc}") from exc

    versions = [
        pkg.get("version")
        for pkg in map(_as_dict, _as_list(parsed.get("package")) or [])
        if pkg is not None and pkg.get("name") == EXPECTED_PACKAGE_NAME and "source" not in pkg
    ]
    if len(versions) != 1:
        raise ReleasePlanError(
            f"rust/Cargo.lock must have exactly one local {EXPECTED_PACKAGE_NAME!r} package, "
            f"found {len(versions)}"
        )
    if versions[0] != expected_version:
        raise ReleasePlanError(
            f"rust/Cargo.lock version drift: found {versions[0]!r}, expected {expected_version!r}"
        )
    return "rust/Cargo.lock"


def verify_python_pyproject(repo_root: Path, expected_version: str) -> str:
    """Verify `python/pyproject.toml` declares matching static version or dynamic versioning."""
    pyproject_path = repo_root / "python" / "pyproject.toml"
    if not pyproject_path.is_file():
        raise ReleasePlanError(f"Missing Python manifest: {pyproject_path}")

    try:
        parsed = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    except tomllib.TOMLDecodeError as exc:
        raise ReleasePlanError(f"Invalid TOML in {pyproject_path}: {exc}") from exc

    project = _as_dict(parsed.get("project"))
    if project is None:
        raise ReleasePlanError("python/pyproject.toml is missing [project] table")

    static_version = project.get("version")
    if static_version is not None:
        expected_pep440 = semver_to_pep440(expected_version)
        if not isinstance(static_version, str) or static_version != expected_pep440:
            raise ReleasePlanError(
                f"python/pyproject.toml version drift: found {static_version!r}, "
                f"expected {expected_pep440!r}"
            )
        return "python/pyproject.toml"

    dynamic = _as_list(project.get("dynamic"))
    if dynamic is None or "version" not in dynamic:
        raise ReleasePlanError(
            'python/pyproject.toml must declare static `version` or `dynamic = ["version"]`'
        )
    return "python/pyproject.toml"


def _strip_trailing_html_comments(lines: list[str]) -> list[str]:
    """Remove trailing standalone `<!-- ... -->` blocks (such as doc guideline footers)."""
    trimmed = list(lines)
    while trimmed:
        while trimmed and not trimmed[-1].strip():
            trimmed.pop()
        if not trimmed or not trimmed[-1].strip().endswith("-->"):
            break
        start_idx: int | None = None
        for idx in range(len(trimmed) - 1, -1, -1):
            stripped = trimmed[idx].strip()
            if idx < len(trimmed) - 1 and "-->" in stripped:
                # An earlier comment already closed before the final line, so the final line's
                # `-->` is an inline trailing comment rather than a standalone footer block.
                break
            if stripped.startswith("<!--"):
                start_idx = idx
                break
        if start_idx is None:
            break
        del trimmed[start_idx:]
    while trimmed and not trimmed[0].strip():
        trimmed.pop(0)
    while trimmed and not trimmed[-1].strip():
        trimmed.pop()
    return trimmed


def _has_substantive_release_content(lines: list[str]) -> bool:
    """Return True when extracted notes contain non-empty prose or list content beyond headings."""
    in_comment = False
    for line in lines:
        stripped = line.strip()
        if not stripped:
            continue
        if in_comment:
            if "-->" in stripped:
                in_comment = False
            continue
        if stripped.startswith("<!--"):
            if "-->" not in stripped:
                in_comment = True
            continue
        if stripped.startswith("#"):
            continue
        return True
    return False


def extract_changelog_notes(changelog_text: str, version: str) -> str:
    """Extract the exact GitHub Release body for `## [<version>]` from `CHANGELOG.md`."""
    validate_semver(version)
    lines = changelog_text.splitlines()
    matches: list[int] = []
    h2_indices: list[int] = []

    active_fence_char: str | None = None
    active_fence_len = 0

    for idx, line in enumerate(lines):
        fence_match = _FENCE_RE.match(line)
        if fence_match is not None:
            fence = fence_match.group("fence")
            if active_fence_char is None:
                active_fence_char = fence[0]
                active_fence_len = len(fence)
                continue
            if fence[0] == active_fence_char and len(fence) >= active_fence_len:
                if not line[fence_match.end() :].strip():
                    active_fence_char = None
                    active_fence_len = 0
                    continue
        if active_fence_char is not None:
            continue

        if _CHANGELOG_H2_RE.match(line):
            h2_indices.append(idx)
            release_match = _CHANGELOG_RELEASE_H2_RE.match(line)
            if release_match is not None and release_match.group("label") == version:
                matches.append(idx)

    if not matches:
        raise ReleasePlanError(f"CHANGELOG.md is missing release section '## [{version}]'")
    if len(matches) > 1:
        raise ReleasePlanError(f"CHANGELOG.md contains duplicate '## [{version}]' sections")

    start_idx = matches[0]
    next_h2 = next((i for i in h2_indices if i > start_idx), len(lines))
    body_lines = _strip_trailing_html_comments(lines[start_idx + 1 : next_h2])
    if not body_lines or not _has_substantive_release_content(body_lines):
        raise ReleasePlanError(f"CHANGELOG.md section '## [{version}]' has empty release notes")
    return "\n".join(body_lines)


def verify_changelog(repo_root: Path, expected_version: str) -> str:
    """Verify `CHANGELOG.md` contains non-empty notes for `expected_version` and return them."""
    changelog_path = repo_root / "CHANGELOG.md"
    if not changelog_path.is_file():
        raise ReleasePlanError(f"Missing CHANGELOG.md: {changelog_path}")
    return extract_changelog_notes(changelog_path.read_text(encoding="utf-8"), expected_version)


def verify_readmes_for_release(repo_root: Path) -> None:
    """
    Reject a release while a package README says that there is none. The registries show the
    README of a version for good.
    """
    for package in ("python", "rust", "typescript"):
        readme = repo_root / package / "README.md"
        if readme.is_file() and "no published release yet" in readme.read_text(encoding="utf-8"):
            raise ReleasePlanError(
                f"{package}/README.md says that there is no published release yet: "
                "restore its install commands before the tag"
            )


def _sha256_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            size += len(chunk)
            hasher.update(chunk)
    return size, hasher.hexdigest()


def _unexpected_members(members: list[tuple[str, str]], allowed: re.Pattern[str]) -> list[str]:
    """
    Names of the `(name, kind)` members that do not belong in the package.

    A file must match `allowed` and occur once; a directory must hold such a file. The patterns in
    this module match whole names from a small set of plain characters, so an absolute name, a `..`
    or empty component, a backslash, or a drive never matches. A link or device is "other".
    """
    files = [name for name, kind in members if kind == "file"]
    return [
        name
        for name, kind in members
        if not (
            (kind == "file" and allowed.fullmatch(name) and files.count(name) == 1)
            or (kind == "directory" and any(f.startswith(f"{name}/") for f in files))
        )
    ]


def _zip_kind(info: zipfile.ZipInfo) -> str:
    if info.is_dir():
        return "directory"
    # A zip entry can have no Unix file type.
    return "file" if stat.S_IFMT(info.external_attr >> 16) in (0, stat.S_IFREG) else "other"


def _tar_kind(info: tarfile.TarInfo) -> str:
    return "file" if info.isfile() else "directory" if info.isdir() else "other"


def _read_archive(
    path: Path,
    relpath: str,
    *,
    metadata: str,
    others: tuple[str, ...],
    optional: str | None = None,
) -> str:
    """
    Check the members of the archive `path` and return the text of its `metadata` file.

    The archive must contain that file and `others`. It can also contain files whose name matches
    the pattern `optional`.
    """
    required = {metadata, *others}
    patterns = [*map(re.escape, required), *([optional] if optional else [])]
    allowed = re.compile("|".join(patterns))

    def check(members: list[tuple[str, str]]) -> None:
        unexpected = _unexpected_members(members, allowed)
        if unexpected:
            raise ReleasePlanError(
                f"{relpath} has {len(unexpected)} unexpected member(s): {unexpected[:10]}"
            )
        missing = sorted(required.difference(name for name, _ in members))
        if missing:
            raise ReleasePlanError(f"{relpath} is missing {missing}")

    try:
        if path.suffix == ".whl":
            with zipfile.ZipFile(path) as zf:
                # `filename` is already cleaned up; `orig_filename` is what the archive says.
                check([(i.orig_filename.removesuffix("/"), _zip_kind(i)) for i in zf.infolist()])
                return zf.read(metadata).decode("utf-8")
        with tarfile.open(path, "r:gz") as tf:
            check([(i.name, _tar_kind(i)) for i in tf.getmembers()])
            extracted = tf.extractfile(metadata)
            assert extracted is not None, "check() accepts only regular files"
            return extracted.read().decode("utf-8")
    except (zipfile.BadZipFile, tarfile.TarError, UnicodeDecodeError, OSError) as exc:
        raise ReleasePlanError(f"Failed to read {relpath}: {exc}") from exc


def _inspect_python_wheel(
    path: Path,
    relpath: str,
    expected_version: str,
) -> ArtifactRecord:
    expected_pep440 = semver_to_pep440(expected_version)
    dist_info = f"{EXPECTED_PACKAGE_NAME}-{expected_pep440}.dist-info"
    entry_points_member = f"{dist_info}/entry_points.txt"
    metadata_text = _read_archive(
        path,
        relpath,
        metadata=f"{dist_info}/METADATA",
        others=(
            *(f"xflock/{name}" for name in _PYTHON_SOURCES),
            *(
                f"{dist_info}/{name}"
                for name in ("WHEEL", "RECORD", "entry_points.txt", "licenses/LICENSE")
            ),
        ),
    )
    try:
        with zipfile.ZipFile(path) as zf:
            ep_raw = zf.read(entry_points_member).decode("utf-8")
    except (zipfile.BadZipFile, UnicodeDecodeError, OSError) as exc:
        raise ReleasePlanError(f"Failed to read {entry_points_member} in {relpath}: {exc}") from exc
    ep_norm = (
        "\n".join(
            line.strip() for line in ep_raw.replace("\r\n", "\n").splitlines() if line.strip()
        )
        + "\n"
    )
    if ep_norm != _EXPECTED_WHEEL_ENTRY_POINTS:
        raise ReleasePlanError(
            f"Wheel {relpath} {entry_points_member} mismatch: got {ep_norm!r}, "
            f"expected {_EXPECTED_WHEEL_ENTRY_POINTS!r}"
        )

    parsed = Parser().parsestr(metadata_text)
    pkg_name = parsed.get("Name")
    pkg_version = parsed.get("Version")
    if not pkg_name or not pkg_version:
        raise ReleasePlanError(f"Wheel {relpath} METADATA is missing Name or Version")
    if pkg_name != EXPECTED_PACKAGE_NAME:
        raise ReleasePlanError(
            f"Wheel {relpath} METADATA Name mismatch: found {pkg_name!r}, "
            f"expected {EXPECTED_PACKAGE_NAME!r}"
        )
    if pkg_version != expected_pep440:
        raise ReleasePlanError(
            f"Wheel {relpath} METADATA Version drift: found {pkg_version!r}, "
            f"expected {expected_pep440!r}"
        )

    expected_filename = f"{EXPECTED_PACKAGE_NAME}-{expected_pep440}-py3-none-any.whl"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"Wheel filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="pypi",
        artifact_type="python_wheel",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _inspect_python_sdist(
    path: Path,
    relpath: str,
    expected_version: str,
) -> ArtifactRecord:
    expected_pep440 = semver_to_pep440(expected_version)
    expected_root = f"{EXPECTED_PACKAGE_NAME}-{expected_pep440}"
    pkg_info_text = _read_archive(
        path,
        relpath,
        metadata=f"{expected_root}/PKG-INFO",
        others=(
            *(f"{expected_root}/{name}" for name in ("README.md", "LICENSE", "pyproject.toml")),
            *(f"{expected_root}/src/xflock/{name}" for name in _PYTHON_SOURCES),
        ),
        optional=rf"{re.escape(expected_root)}/(?:\.gitignore|tests/[a-z0-9_]+\.py)",
    )

    parsed = Parser().parsestr(pkg_info_text)
    pkg_name = parsed.get("Name")
    pkg_version = parsed.get("Version")
    if not pkg_name or not pkg_version:
        raise ReleasePlanError(f"Python sdist {relpath} PKG-INFO is missing Name or Version")
    if pkg_name != EXPECTED_PACKAGE_NAME:
        raise ReleasePlanError(
            f"Python sdist {relpath} PKG-INFO Name mismatch: found {pkg_name!r}, "
            f"expected {EXPECTED_PACKAGE_NAME!r}"
        )
    if pkg_version != expected_pep440:
        raise ReleasePlanError(
            f"Python sdist {relpath} PKG-INFO Version drift: found {pkg_version!r}, "
            f"expected {expected_pep440!r}"
        )
    expected_filename = f"{expected_root}.tar.gz"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"Python sdist filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="pypi",
        artifact_type="python_sdist",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _inspect_npm_tarball(
    path: Path,
    relpath: str,
    expected_version: str,
) -> ArtifactRecord:
    package_json = _read_archive(
        path,
        relpath,
        metadata="package/package.json",
        others=(
            "package/README.md",
            "package/LICENSE",
            "package/dist/index.mjs",
            "package/dist/index.d.mts",
        ),
    )
    try:
        pkg_raw = json.loads(package_json)
    except json.JSONDecodeError as exc:
        raise ReleasePlanError(f"Failed to read npm tarball {relpath}: {exc}") from exc

    pkg_dict = _as_dict(pkg_raw)
    if pkg_dict is None:
        raise ReleasePlanError(f"npm tarball {relpath} package/package.json is not a JSON object")
    pkg_name = pkg_dict.get("name")
    pkg_version = pkg_dict.get("version")
    if not isinstance(pkg_name, str) or not pkg_name:
        raise ReleasePlanError(f"npm tarball {relpath} package/package.json is missing name")
    if pkg_name != EXPECTED_PACKAGE_NAME:
        raise ReleasePlanError(
            f"npm tarball {relpath} package/package.json name mismatch: found {pkg_name!r}, "
            f"expected {EXPECTED_PACKAGE_NAME!r}"
        )
    if not isinstance(pkg_version, str) or pkg_version != expected_version:
        raise ReleasePlanError(
            f"npm tarball {relpath} package/package.json version drift: found {pkg_version!r}, "
            f"expected {expected_version!r}"
        )
    expected_filename = f"{EXPECTED_PACKAGE_NAME}-{expected_version}.tgz"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"npm tarball filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="npm",
        artifact_type="npm_tarball",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


def _inspect_rust_crate(
    path: Path,
    relpath: str,
    expected_version: str,
) -> ArtifactRecord:
    expected_root = f"{EXPECTED_PACKAGE_NAME}-{expected_version}"
    cargo_toml = _read_archive(
        path,
        relpath,
        metadata=f"{expected_root}/Cargo.toml",
        others=(
            *(f"{expected_root}/{name}" for name in ("Cargo.lock", "README.md", "LICENSE")),
            *(f"{expected_root}/src/{name}" for name in _RUST_SOURCES),
        ),
        optional=(
            rf"{re.escape(expected_root)}/(?:Cargo\.toml\.orig|\.cargo_vcs_info\.json"
            r"|(?:tests|examples)/[a-z0-9_-]+\.rs)"
        ),
    )
    try:
        cargo_data = tomllib.loads(cargo_toml)
    except tomllib.TOMLDecodeError as exc:
        raise ReleasePlanError(f"Failed to read Rust crate {relpath}: {exc}") from exc

    pkg = _as_dict(cargo_data.get("package"))
    if pkg is None:
        raise ReleasePlanError(f"Rust crate {relpath} Cargo.toml is missing [package]")
    pkg_name = pkg.get("name")
    if not isinstance(pkg_name, str) or not pkg_name:
        raise ReleasePlanError(f"Rust crate {relpath} Cargo.toml is missing [package].name")
    if pkg_name != EXPECTED_PACKAGE_NAME:
        raise ReleasePlanError(
            f"Rust crate {relpath} Cargo.toml [package].name mismatch: found {pkg_name!r}, "
            f"expected {EXPECTED_PACKAGE_NAME!r}"
        )

    pkg_version = _extract_cargo_package_version(cargo_data, f"Rust crate {relpath} Cargo.toml")
    if pkg_version != expected_version:
        raise ReleasePlanError(
            f"Rust crate {relpath} Cargo.toml version drift: found {pkg_version!r}, "
            f"expected {expected_version!r}"
        )
    # It would run on every machine that builds the crate. Without the key, Cargo runs `build.rs`,
    # which is not in the list above.
    if pkg.get("build", False) is not False:
        raise ReleasePlanError(f"Rust crate {relpath} has a build script: {pkg['build']!r}")
    expected_filename = f"{expected_root}.crate"
    if path.name != expected_filename:
        raise ReleasePlanError(
            f"Rust crate filename {path.name!r} does not match expected {expected_filename!r}"
        )

    size_bytes, digest = _sha256_file(path)
    return ArtifactRecord(
        filename=path.name,
        relpath=relpath,
        channel="crates.io",
        artifact_type="rust_crate",
        package_name=pkg_name,
        package_version=pkg_version,
        size_bytes=size_bytes,
        sha256=digest,
    )


_INSPECTORS = {
    ".whl": _inspect_python_wheel,
    ".tar.gz": _inspect_python_sdist,
    ".tgz": _inspect_npm_tarball,
    ".crate": _inspect_rust_crate,
}


def _find_artifacts(artifacts_dir: Path) -> dict[str, Path]:
    """Return the artifacts below `artifacts_dir` by relative path. Reject any file but these."""
    if not artifacts_dir.is_dir():
        raise ReleasePlanError(f"Artifacts directory does not exist: {artifacts_dir}")
    found: dict[str, Path] = {}
    for candidate in sorted(artifacts_dir.rglob("*")):
        relpath = candidate.relative_to(artifacts_dir).as_posix()
        if candidate.is_symlink():
            raise ReleasePlanError(f"Refusing symlink in {artifacts_dir}: {relpath!r}")
        if candidate.is_dir() or relpath in _OTHER_RELEASE_FILES:
            continue
        if not candidate.is_file() or not candidate.name.endswith(tuple(_INSPECTORS)):
            raise ReleasePlanError(f"{artifacts_dir} has an unexpected file: {relpath!r}")
        found[relpath] = candidate
    return found


def inspect_artifacts(artifacts_dir: Path, expected_version: str) -> tuple[ArtifactRecord, ...]:
    """
    Validate the release artifacts under `artifacts_dir` against `expected_version`.

    A release has exactly one artifact of each type: wheel, sdist, npm tarball, and crate.
    """
    records: list[ArtifactRecord] = []
    seen_filenames: dict[str, str] = {}

    for relpath, path in _find_artifacts(artifacts_dir).items():
        if path.name in seen_filenames:
            raise ReleasePlanError(
                f"Duplicate artifact filename {path.name!r} at "
                f"{seen_filenames[path.name]!r} and {relpath!r}"
            )
        seen_filenames[path.name] = relpath
        inspect = next(fn for suffix, fn in _INSPECTORS.items() if path.name.endswith(suffix))
        records.append(inspect(path, relpath, expected_version))

    # One name per type, and no name twice, so there cannot be two artifacts of one type.
    missing = sorted(VALID_ARTIFACT_TYPES.difference(rec.artifact_type for rec in records))
    if missing:
        raise ReleasePlanError(
            f"Artifacts directory {artifacts_dir} is missing release artifact type(s): {missing}"
        )

    records.sort(key=lambda r: r.relpath)
    return tuple(records)


def build_artifact_manifest(
    version: str,
    artifacts: tuple[ArtifactRecord, ...],
    *,
    source_commit: str | None = None,
    release_tag: str | None = None,
) -> ArtifactManifest:
    """Construct a frozen, deterministic artifact manifest with no publication state."""
    validate_semver(version)
    resolved_tag = f"v{version}" if release_tag is None else verify_expect_tag(version, release_tag)
    if not artifacts:
        raise ReleasePlanError("Cannot build an artifact manifest with zero artifacts")
    return ArtifactManifest(
        schema_version=ARTIFACT_MANIFEST_SCHEMA,
        record_kind=ARTIFACT_MANIFEST_RECORD_KIND,
        release_version=version,
        release_tag=resolved_tag,
        source_commit=source_commit,
        artifacts=tuple(sorted(artifacts, key=lambda r: r.relpath)),
    )


def write_artifact_manifest(manifest: ArtifactManifest, manifest_path: Path) -> str:
    """Atomically write `manifest` as deterministic JSON and return its SHA-256 hex digest."""
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    payload = manifest.to_json().encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()

    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{manifest_path.name}.",
        suffix=".tmp",
        dir=manifest_path.parent,
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, manifest_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return digest


def _validate_manifest_relpath(relpath: str) -> str:
    if not relpath or relpath.startswith("/") or "\\" in relpath:
        raise ReleasePlanError(f"Invalid artifact relpath in manifest: {relpath!r}")
    parts = relpath.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ReleasePlanError(f"Unsafe artifact relpath in manifest: {relpath!r}")
    return relpath


def _parse_manifest_artifact(raw: object, index: int) -> ArtifactRecord:
    entry = _as_dict(raw)
    if entry is None:
        raise ReleasePlanError(f"Manifest artifacts[{index}] must be a JSON object")

    forbidden = FORBIDDEN_EVIDENCE_KEYS.intersection(entry.keys())
    if forbidden:
        raise ReleasePlanError(
            f"Artifact manifest entry {index} contains publication-evidence field(s) "
            f"{sorted(forbidden)}; keep artifact manifests immutable and separate from evidence"
        )

    def _req_str(key: str) -> str:
        val = entry.get(key)
        if not isinstance(val, str) or not val:
            raise ReleasePlanError(f"Manifest artifacts[{index}].{key} must be a non-empty string")
        return val

    filename = _req_str("filename")
    relpath = _validate_manifest_relpath(_req_str("relpath"))
    channel = _req_str("channel")
    if channel not in VALID_CHANNELS:
        raise ReleasePlanError(f"Manifest artifacts[{index}].channel invalid: {channel!r}")
    artifact_type = _req_str("artifact_type")
    if artifact_type not in VALID_ARTIFACT_TYPES:
        raise ReleasePlanError(
            f"Manifest artifacts[{index}].artifact_type invalid: {artifact_type!r}"
        )
    package_name = _req_str("package_name")
    package_version = _req_str("package_version")
    sha256 = _req_str("sha256")
    if not _HEX_SHA256_RE.fullmatch(sha256):
        raise ReleasePlanError(
            f"Manifest artifacts[{index}].sha256 must be 64 lowercase hex chars, got {sha256!r}"
        )
    size_bytes = entry.get("size_bytes")
    if isinstance(size_bytes, bool) or not isinstance(size_bytes, int) or size_bytes < 0:
        raise ReleasePlanError(
            f"Manifest artifacts[{index}].size_bytes must be a non-negative integer"
        )

    return ArtifactRecord(
        filename=filename,
        relpath=relpath,
        channel=channel,
        artifact_type=artifact_type,
        package_name=package_name,
        package_version=package_version,
        size_bytes=size_bytes,
        sha256=sha256,
    )


def verify_artifact_manifest(
    manifest_path: Path,
    artifacts_dir: Path,
    *,
    expected_version: str | None = None,
    expected_tag: str | None = None,
    expected_commit: str | None = None,
) -> tuple[ArtifactManifest, str]:
    """Verify an immutable SHA-256 artifact manifest against files on disk in `artifacts_dir`."""
    if not manifest_path.is_file():
        raise ReleasePlanError(f"Artifact manifest does not exist: {manifest_path}")
    raw_bytes = manifest_path.read_bytes()
    manifest_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ReleasePlanError(f"Invalid artifact manifest JSON in {manifest_path}: {exc}") from exc

    doc = _as_dict(parsed)
    if doc is None:
        raise ReleasePlanError(f"Artifact manifest {manifest_path} must be a JSON object")

    forbidden = FORBIDDEN_EVIDENCE_KEYS.intersection(doc.keys())
    if forbidden:
        raise ReleasePlanError(
            f"Artifact manifest {manifest_path} contains publication-evidence field(s) "
            f"{sorted(forbidden)}; keep artifact manifests immutable and separate from evidence"
        )

    if doc.get("schema_version") != ARTIFACT_MANIFEST_SCHEMA:
        raise ReleasePlanError(
            f"Unsupported manifest schema_version {doc.get('schema_version')!r}, "
            f"expected {ARTIFACT_MANIFEST_SCHEMA!r}"
        )
    if doc.get("record_kind") != ARTIFACT_MANIFEST_RECORD_KIND:
        raise ReleasePlanError(
            f"Manifest record_kind must be {ARTIFACT_MANIFEST_RECORD_KIND!r}, "
            f"got {doc.get('record_kind')!r}"
        )

    raw_version = doc.get("release_version")
    if not isinstance(raw_version, str):
        raise ReleasePlanError("Manifest release_version must be a string")
    release_version = validate_semver(raw_version)

    raw_tag = doc.get("release_tag")
    if not isinstance(raw_tag, str):
        raise ReleasePlanError("Manifest release_tag must be a string")
    release_tag = verify_expect_tag(release_version, raw_tag)

    raw_commit = doc.get("source_commit")
    if raw_commit is not None and (not isinstance(raw_commit, str) or not raw_commit):
        raise ReleasePlanError("Manifest source_commit must be a non-empty string or null")

    if expected_version is not None and release_version != expected_version:
        raise ReleasePlanError(
            f"Manifest release_version {release_version!r} does not match expected "
            f"{expected_version!r}"
        )
    if expected_tag is not None and release_tag != expected_tag:
        raise ReleasePlanError(
            f"Manifest release_tag {release_tag!r} does not match expected {expected_tag!r}"
        )
    if expected_commit is not None and raw_commit != expected_commit:
        raise ReleasePlanError(
            f"Manifest source_commit {raw_commit!r} does not match expected {expected_commit!r}"
        )

    raw_artifacts = _as_list(doc.get("artifacts"))
    if not raw_artifacts:
        raise ReleasePlanError("Manifest artifacts must be a non-empty list")

    manifest_records: list[ArtifactRecord] = []
    seen_relpaths: set[str] = set()
    for idx, item in enumerate(raw_artifacts):
        record = _parse_manifest_artifact(item, idx)
        if record.relpath in seen_relpaths:
            raise ReleasePlanError(f"Duplicate artifact relpath in manifest: {record.relpath!r}")
        seen_relpaths.add(record.relpath)
        manifest_records.append(record)

    # Compare discovered artifact relpaths against the manifest before deep archive inspection so
    # missing or unmanifested files always produce crisp manifest-drift errors.
    discovered_relpaths = _find_artifacts(artifacts_dir).keys()

    expected_by_relpath = {r.relpath: r for r in manifest_records}
    missing_on_disk = sorted(expected_by_relpath.keys() - discovered_relpaths)
    if missing_on_disk:
        raise ReleasePlanError(
            f"Artifact(s) listed in manifest are missing from {artifacts_dir}: {missing_on_disk}"
        )
    extra_on_disk = sorted(discovered_relpaths - expected_by_relpath.keys())
    if extra_on_disk:
        raise ReleasePlanError(
            f"Unmanifested artifact(s) present in {artifacts_dir}: {extra_on_disk}"
        )

    actual_records = inspect_artifacts(artifacts_dir, release_version)
    actual_by_relpath = {r.relpath: r for r in actual_records}

    for relpath, expected in sorted(expected_by_relpath.items()):
        actual = actual_by_relpath[relpath]
        if actual.sha256 != expected.sha256:
            raise ReleasePlanError(
                f"SHA-256 tamper detected for {relpath}: expected {expected.sha256}, "
                f"got {actual.sha256}"
            )
        if actual.size_bytes != expected.size_bytes:
            raise ReleasePlanError(
                f"Size mismatch for {relpath}: expected {expected.size_bytes} bytes, "
                f"got {actual.size_bytes}"
            )
        if actual != expected:
            raise ReleasePlanError(
                f"Metadata mismatch for {relpath}: manifest={expected.to_dict()!r}, "
                f"actual={actual.to_dict()!r}"
            )

    manifest = ArtifactManifest(
        schema_version=ARTIFACT_MANIFEST_SCHEMA,
        record_kind=ARTIFACT_MANIFEST_RECORD_KIND,
        release_version=release_version,
        release_tag=release_tag,
        source_commit=raw_commit,
        artifacts=tuple(sorted(manifest_records, key=lambda r: r.relpath)),
    )
    return manifest, manifest_sha256


def verify_release_plan(
    repo_root: Path = REPO_ROOT,
    *,
    expect_tag: str | None = None,
    expect_version: str | None = None,
    expect_commit: str | None = None,
    check_main_ancestry: bool = False,
    commit_ref: str = "HEAD",
    main_ref: str = DEFAULT_MAIN_REF,
    extract_notes_version: str | None = None,
    artifacts_dir: Path | None = None,
    write_manifest_path: Path | None = None,
    verify_manifest_path: Path | None = None,
) -> ReleasePlanResult:
    """Run all configured release-plan checks against `repo_root` and optional artifacts."""
    if write_manifest_path is not None and artifacts_dir is None:
        raise ReleasePlanError("--write-manifest requires --artifacts-dir")
    if verify_manifest_path is not None and artifacts_dir is None:
        raise ReleasePlanError("--verify-manifest requires --artifacts-dir")
    if write_manifest_path is not None and verify_manifest_path is not None:
        raise ReleasePlanError("Pass either --write-manifest or --verify-manifest, not both")

    version = read_version_file(repo_root / "VERSION")
    checked_targets: list[str] = ["VERSION"]
    if expect_version is not None:
        validate_semver(expect_version)
        if expect_version != version:
            raise ReleasePlanError(
                f"--expect-version {expect_version!r} does not match root VERSION {version!r}"
            )

    resolved_tag: str | None = None
    if expect_tag is not None:
        resolved_tag = verify_expect_tag(version, expect_tag)

    if extract_notes_version is not None:
        validate_semver(extract_notes_version)
        if extract_notes_version != version:
            raise ReleasePlanError(
                f"--extract-notes version {extract_notes_version!r} does not match "
                f"root VERSION {version!r}"
            )

    if check_main_ancestry:
        source_commit: str | None = verify_main_ancestry(
            repo_root, commit_ref=commit_ref, main_ref=main_ref
        )
    else:
        source_commit = resolve_git_commit(repo_root, commit_ref=commit_ref)
    if expect_commit is not None and source_commit != expect_commit:
        raise ReleasePlanError(
            f"--expect-commit {expect_commit!r} does not match the resolved commit "
            f"{source_commit!r}"
        )
    if write_manifest_path is not None:
        _require_checked_out(repo_root, source_commit)

    checked_targets.append(verify_typescript_package(repo_root, version))
    checked_targets.append(verify_rust_crate_manifest(repo_root, version))
    checked_targets.append(verify_rust_lockfile(repo_root, version))

    checked_targets.append(verify_python_pyproject(repo_root, version))

    changelog_notes = verify_changelog(repo_root, version)
    checked_targets.append("CHANGELOG.md")

    artifacts: tuple[ArtifactRecord, ...] = ()
    manifest_sha256: str | None = None

    if artifacts_dir is not None:
        if resolved_tag is not None:
            verify_readmes_for_release(repo_root)
        if verify_manifest_path is not None:
            manifest, manifest_sha256 = verify_artifact_manifest(
                verify_manifest_path,
                artifacts_dir,
                expected_version=version,
                expected_tag=resolved_tag,
            )
            if manifest.source_commit != source_commit:
                raise ReleasePlanError(
                    f"Manifest source_commit {manifest.source_commit!r} does not match the "
                    f"resolved commit {source_commit!r}"
                )
            artifacts = manifest.artifacts
        else:
            artifacts = inspect_artifacts(artifacts_dir, version)
            if write_manifest_path is not None:
                manifest = build_artifact_manifest(
                    version,
                    artifacts,
                    source_commit=source_commit,
                    release_tag=resolved_tag,
                )
                manifest_sha256 = write_artifact_manifest(manifest, write_manifest_path)

    return ReleasePlanResult(
        version=version,
        expected_tag=resolved_tag,
        source_commit=source_commit,
        checked_targets=tuple(checked_targets),
        changelog_notes=changelog_notes,
        artifacts=artifacts,
        manifest_sha256=manifest_sha256,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verify release version agreement across VERSION, package manifests, CHANGELOG.md, "
            "and built release artifacts."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Repository root containing VERSION, CHANGELOG.md, and language packages.",
    )
    parser.add_argument(
        "--expect-tag",
        default=None,
        help="Optional Git release tag (e.g. v0.1.0) that must equal v<VERSION>.",
    )
    parser.add_argument(
        "--expect-version",
        default=None,
        help="Optional expected SemVer release version (e.g. 0.1.0) to enforce against manifests.",
    )
    parser.add_argument(
        "--expect-commit",
        default=None,
        help="Full SHA that --commit (or the manifest, with --manifest-only) must name.",
    )
    parser.add_argument(
        "--check-main-ancestry",
        action="store_true",
        help="Verify `git merge-base --is-ancestor <commit> <main-ref>`.",
    )
    parser.add_argument(
        "--commit",
        default=None,
        help="Git commit ref to verify and record in artifact manifests (default: HEAD).",
    )
    parser.add_argument(
        "--main-ref",
        default=None,
        help=f"Full ref name used by --check-main-ancestry (default: {DEFAULT_MAIN_REF}).",
    )
    parser.add_argument(
        "--extract-notes",
        metavar="VERSION",
        default=None,
        help="Validate release plan and print the exact GitHub Release body for VERSION to stdout.",
    )
    parser.add_argument(
        "--artifacts-dir",
        type=Path,
        default=None,
        help="Directory that holds all four built artifacts (.whl, .tar.gz, .tgz, .crate).",
    )
    parser.add_argument(
        "--write-manifest",
        type=Path,
        default=None,
        help="Write an immutable SHA-256 artifact manifest JSON (requires --artifacts-dir).",
    )
    parser.add_argument(
        "--verify-manifest",
        type=Path,
        default=None,
        help="Verify --artifacts-dir against an immutable SHA-256 artifact manifest JSON.",
    )
    parser.add_argument(
        "--manifest-only",
        action="store_true",
        help=(
            "Skip repository manifest checks and verify only --verify-manifest against "
            "--artifacts-dir (for checkout-free publish jobs)."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON summary to stdout (cannot be combined with --extract-notes).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        if args.json and args.extract_notes is not None:
            raise ReleasePlanError("--json cannot be combined with --extract-notes")

        if args.manifest_only:
            if args.verify_manifest is None or args.artifacts_dir is None:
                raise ReleasePlanError(
                    "--manifest-only requires both --verify-manifest and --artifacts-dir"
                )
            repository_flags = {
                "--check-main-ancestry": args.check_main_ancestry or None,
                "--commit": args.commit,
                "--extract-notes": args.extract_notes,
                "--main-ref": args.main_ref,
                "--repo-root": args.repo_root,
                "--write-manifest": args.write_manifest,
            }
            ignored = [flag for flag, value in repository_flags.items() if value is not None]
            if ignored:
                raise ReleasePlanError(
                    f"--manifest-only cannot be combined with {', '.join(ignored)}"
                )
            manifest, manifest_sha256 = verify_artifact_manifest(
                args.verify_manifest,
                args.artifacts_dir,
                expected_version=args.expect_version,
                expected_tag=args.expect_tag,
                expected_commit=args.expect_commit,
            )
            if args.json:
                print(
                    json.dumps(
                        {
                            "artifacts": [a.to_dict() for a in manifest.artifacts],
                            "manifest_sha256": manifest_sha256,
                            "release_tag": manifest.release_tag,
                            "release_version": manifest.release_version,
                            "source_commit": manifest.source_commit,
                        },
                        indent=2,
                        sort_keys=True,
                    )
                )
            else:
                print(
                    f"Verified artifact manifest for {manifest.release_tag} "
                    f"({len(manifest.artifacts)} artifacts, manifest_sha256={manifest_sha256})"
                )
            return 0

        if args.main_ref is not None and not args.check_main_ancestry:
            raise ReleasePlanError("--main-ref requires --check-main-ancestry")
        result = verify_release_plan(
            REPO_ROOT if args.repo_root is None else args.repo_root,
            expect_tag=args.expect_tag,
            expect_version=args.expect_version,
            expect_commit=args.expect_commit,
            check_main_ancestry=args.check_main_ancestry,
            commit_ref="HEAD" if args.commit is None else args.commit,
            main_ref=DEFAULT_MAIN_REF if args.main_ref is None else args.main_ref,
            extract_notes_version=args.extract_notes,
            artifacts_dir=args.artifacts_dir,
            write_manifest_path=args.write_manifest,
            verify_manifest_path=args.verify_manifest,
        )
    except ReleasePlanError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if args.extract_notes is not None:
        print(result.changelog_notes)
    elif args.json:
        print(json.dumps(result.to_dict(), indent=2, sort_keys=True))
    else:
        parts = [f"version={result.version}"]
        if result.expected_tag is not None:
            parts.append(f"tag={result.expected_tag}")
        parts.append(f"targets={','.join(result.checked_targets)}")
        if result.artifacts:
            parts.append(f"artifacts={len(result.artifacts)}")
        if result.manifest_sha256 is not None:
            parts.append(f"manifest_sha256={result.manifest_sha256}")
        print(f"Verified release plan: {' '.join(parts)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
